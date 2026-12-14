#!/usr/bin/env python3
"""Passive, service-level TCP health monitor. Python 3.10+, stdlib only."""
from __future__ import annotations

import argparse
import collections
import contextlib
import dataclasses
import ipaddress
import json
import math
import os
import signal
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

if __package__:
    from .auto_scope import ScopeError, Service, discover
else:
    from auto_scope import ScopeError, Service, discover

VERSION = "3.1.0"
MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', 10**6), b'\xa1\xb2\xc3\xd4': ('>', 10**6),
         b'\x4d\x3c\xb2\xa1': ('<', 10**9), b'\xa1\xb2\x3c\x4d': ('>', 10**9)}
LINKTYPES = {0, 1, 101, 108, 113, 228, 229, 276}
MAX_RECORD = 262144

class CaptureError(Exception):
    pass


class CaptureTerminated(KeyboardInterrupt):
    pass


def terminate_capture(signum, frame):
    # One signal is enough to start cleanup and reap the tcpdump subprocess.
    signal.signal(signum, signal.SIG_IGN)
    raise CaptureTerminated


@dataclasses.dataclass(slots=True)
class Packet:
    src: bytes
    dst: bytes
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    payload_wire: int
    payload_captured: int
    family: int
    ip_bytes: int


TCP_FLAGS = ((0x02, 'SYN'), (0x10, 'ACK'), (0x01, 'FIN'), (0x04, 'RST'),
             (0x08, 'PSH'), (0x20, 'URG'), (0x40, 'ECE'), (0x80, 'CWR'))
PACKET_SIGNALS = ('rst_packets', 'syn_retransmissions', 'syn_ack_unmatched')


class PacketLog:
    def __init__(self, limit, duration):
        self.recent = collections.deque(maxlen=limit)
        self.peers = {}
        self.overflow = False
        self.thresholds = {name: max(3, math.ceil(count * duration / 10))
                           for name, count in [('new_syn', 30), ('rst_packets', 5), ('syn_retransmissions', 5)]}
        self.burst_packets = 0

    def observe(self, ts, service, incoming, packet, signal):
        port = service.port if isinstance(service, Service) else service
        if incoming and isinstance(service, Service) and service.direction == 'inbound':
            signal = self.record_peer(service, packet, signal)
        self.recent.append((ts, port, incoming, packet, signal))

    def record_peer(self, service, packet, signal):
        if signal is None and packet.flags & 0x12 != 2:
            return
        key = (packet.src, service)
        if key not in self.peers and len(self.peers) >= 4096:
            self.overflow = True
            return signal
        if key not in self.peers:
            self.peers[key] = collections.Counter()
        counts = self.peers[key]
        counts[signal or 'new_syn'] += 1
        if signal is None and counts['new_syn'] >= self.thresholds['new_syn']:
            self.burst_packets += 1
            return 'syn_burst'
        return signal

    def indicators(self):
        rows = []
        for (src, service), counts in self.peers.items():
            for name, count in counts.items():
                threshold = self.thresholds.get(name)
                rows.append(dict(source=str(ipaddress.ip_address(src)), destination=service.address,
                                 port=service.port, signal=name, count=count, threshold=threshold,
                                 eligible=threshold is not None and count >= threshold))
        rows.sort(key=lambda row: (row['eligible'], row['signal'] != 'new_syn', row['count']), reverse=True)
        return rows[:100]

    def report(self, services, stats, capture):
        packets = sum(service['packets'] for service in services)
        flagged = sum(service[signal] for service in services for signal in PACKET_SIGNALS)
        elapsed = capture.get('elapsed_seconds')
        if capture['mode'] == 'offline' and stats['capture_start'] is not None:
            elapsed = stats['capture_end'] - stats['capture_start']
        return {
            'limit': self.recent.maxlen,
            'packets': packets,
            'flagged_packets': flagged + self.burst_packets,
            'signals': {name: sum(row[name] for row in services) for name in PACKET_SIGNALS}
                       | {'syn_burst': self.burst_packets},
            'thresholds': self.thresholds,
            'indicators': self.indicators(),
            'packets_per_second': round(packets / elapsed, 2) if elapsed else None,
            'items': [
                {
                    'timestamp': datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec='milliseconds'),
                    'service_port': port,
                    'direction': 'incoming' if incoming else 'outgoing',
                    'source': {'address': str(ipaddress.ip_address(packet.src)), 'port': packet.sport},
                    'destination': {'address': str(ipaddress.ip_address(packet.dst)), 'port': packet.dport},
                    'flags': [name for mask, name in TCP_FLAGS if packet.flags & mask],
                    'ip_bytes': packet.ip_bytes,
                    'score': int(signal is not None),
                    'signal': signal,
                }
                for ts, port, incoming, packet, signal in reversed(self.recent)
            ],
        }


def read_pcap(stream, stats, max_packets):
    """Stream classic pcap. Reject unsafe lengths before allocating."""
    header = stream.read(24)
    if len(header) != 24 or header[:4] not in MAGIC:
        raise CaptureError('Invalid or unsupported classic PCAP (PCAPNG is not supported)')
    endian, div = MAGIC[header[:4]]
    major, minor, _, _, snap, linkraw = struct.unpack(endian + 'HHIIII', header[4:])
    link = linkraw & 0xffff
    if (major, minor) != (2, 4) or not 1 <= snap <= MAX_RECORD:
        raise CaptureError('Unsupported PCAP version or snaplen')
    if link not in LINKTYPES:
        raise CaptureError(f'Unsupported PCAP linktype: {link}')
    stats.update(linktype=link, snaplen=snap)
    while stats['records'] < max_packets:
        raw = stream.read(16)
        if not raw:
            return
        if len(raw) != 16:
            raise CaptureError('Truncated PCAP record header')
        sec, frac, cap, orig = struct.unpack(endian + 'IIII', raw)
        if frac >= div or cap > snap or cap > MAX_RECORD or cap > orig:
            raise CaptureError('Invalid PCAP record timestamp or length')
        frame = stream.read(cap)
        if len(frame) != cap:
            raise CaptureError('Truncated PCAP record body')
        stats['records'] += 1
        stats['capture_truncated_packets'] += int(cap < orig)
        stats['captured_bytes'] += cap
        stats['wire_bytes'] += orig
        yield sec + frac / div, link, frame
    # Conservatively mark the limit even when the file contains exactly N records.
    stats['packet_limit_reached'] = True


def unwrap(link, frame):
    if link == 1:
        if len(frame) < 14: return None
        proto, off = int.from_bytes(frame[12:14], 'big'), 14
    elif link in (113, 276):
        off = 16 if link == 113 else 20
        if len(frame) < off: return None
        proto = int.from_bytes(frame[14:16] if link == 113 else frame[:2], 'big')
    elif link in (101, 228, 229):
        return frame if frame else None
    elif link in (0, 108):
        return frame[4:] if len(frame) > 4 else None
    else:
        return None
    while proto in (0x8100, 0x88a8, 0x9100):
        if len(frame) < off + 4: return None
        proto = int.from_bytes(frame[off+2:off+4], 'big')
        off += 4
    return frame[off:] if proto in (0x0800, 0x86dd) else None


def decode(link, frame):
    ip = unwrap(link, frame)
    if not ip: return None, 'non_ip_or_short_link'
    family = ip[0] >> 4
    if family == 4:
        if len(ip) < 20: return None, 'short_ip'
        off = (ip[0] & 15) * 4
        total = int.from_bytes(ip[2:4], 'big')
        if off < 20 or total < off or len(ip) < off: return None, 'invalid_ip'
        if int.from_bytes(ip[6:8], 'big') & 0x3fff: return None, 'fragment'
        proto, src, dst = ip[9], ip[12:16], ip[16:20]
    elif family == 6:
        if len(ip) < 40: return None, 'short_ip'
        total = 40 + int.from_bytes(ip[4:6], 'big')
        if total == 40: return None, 'unsupported_ipv6_jumbo_or_empty'
        proto, off, src, dst = ip[6], 40, ip[8:24], ip[24:40]
        # Bounded parsing of IPv6 extension headers; no fragment reassembly.
        for _ in range(8):
            if proto == 44: return None, 'fragment'
            if proto not in (0, 43, 60, 51): break
            if off + 2 > min(total, len(ip)): return None, 'short_extension'
            next_proto = ip[off]
            size = (ip[off+1]+2)*4 if proto == 51 else (ip[off+1]+1)*8
            if off+size > min(total, len(ip)): return None, 'short_extension'
            off += size
            proto = next_proto
        else:
            return None, 'extension_limit'
    else:
        return None, 'unknown_ip_version'
    if proto != 6: return None, 'non_tcp'
    if off + 20 > min(total, len(ip)): return None, 'short_tcp'
    sport, dport, seq, ack = struct.unpack_from('!HHII', ip, off)
    hlen = (ip[off+12] >> 4)*4
    if hlen < 20 or off+hlen > min(total, len(ip)): return None, 'invalid_tcp_header'
    return Packet(src, dst, sport, dport, seq, ack, ip[off+13],
                  total-off-hlen, min(total, len(ip))-off-hlen, family, total), None


@dataclasses.dataclass(slots=True)
class Pending:
    ts: float
    seq: int
    service: int | Service
    last_seen: float
    retried: bool = False


def new_service():
    return {'packets': 0, 'ipv4_packets': 0, 'ipv6_packets': 0, 'incoming_packets': 0,
            'outgoing_packets': 0, 'payload_wire_bytes': 0, 'payload_captured_bytes': 0,
            'syn_attempts_observed': 0, 'syn_retransmissions': 0, 'syn_ack_matched': 0,
            'syn_ack_unmatched': 0, 'pending_expired': 0, 'pending_evicted': 0,
            'pending_at_end': 0, 'rst_packets': 0, 'fin_packets': 0,
            'timing_samples_omitted': 0}


def quantiles(samples):
    if not samples: return None
    ordered = sorted(samples)
    return {'n': len(ordered), 'p50': round(statistics.median(ordered), 3),
            'p95': round(ordered[max(0, math.ceil(len(ordered)*.95)-1)], 3)}


@dataclasses.dataclass(frozen=True, slots=True)
class Profile:
    min_syn: int
    min_ack_percent: float | None
    max_p95_ms: float | None
    max_rst_percent: float | None

    def apply(self, service):
        attempts = service['syn_attempts_observed']
        timing = service['syn_to_syn_ack_ms']
        packets = service['packets']
        service['profile'] = dataclasses.asdict(self)
        observations = service['profile_observations'] = {}
        anomalies = service['anomalies'] = []

        def check(metric, value, samples, threshold, comparison):
            if threshold is None:
                return
            ready = samples >= self.min_syn and value is not None
            observations[metric] = {'value': value if ready else None, 'samples': samples,
                                    'status': 'observed' if ready else 'insufficient_samples'}
            if ready and (value < threshold if comparison == 'below' else value > threshold):
                anomalies.append(dict(metric=metric, value=round(value, 3), threshold=threshold,
                                      comparison=comparison))

        check('syn_ack_percent', 100 * service['syn_ack_matched'] / attempts if attempts else None,
              attempts, self.min_ack_percent, 'below')
        check('syn_ack_p95_ms', timing['p95'] if timing else None,
              timing['n'] if timing else 0, self.max_p95_ms, 'above')
        check('rst_percent', 100 * service['rst_packets'] / packets if packets else None,
              attempts, self.max_rst_percent, 'above')


class Monitor:
    """Bounded TCP service aggregation with an optional packet header log."""
    def __init__(self, ports, max_flows=10000, max_samples=4096, pending_timeout=60, local_ips=(),
                 scope=None, profiles=None, packet_log_limit=0, duration=10):
        self.ports = set(ports)
        self.local_ips = {ipaddress.ip_address(a).packed for a in local_ips}
        self.scope = scope
        self.profiles = profiles or {}
        self.packet_log = PacketLog(packet_log_limit, duration) if packet_log_limit else None
        self.max_flows, self.max_samples = max_flows, max_samples
        self.timeout = pending_timeout
        self.pending = collections.OrderedDict()
        services = scope.listeners.values() if scope else sorted(self.ports)
        self.services = {service: new_service() for service in services}
        self.samples = {service: [] for service in self.services}
        self.stats = {'records': 0, 'capture_truncated_packets': 0, 'captured_bytes': 0,
                      'wire_bytes': 0, 'decoded_tcp': 0, 'packet_limit_reached': False,
                      'ignored': collections.Counter(), 'timestamp_regressions': 0,
                      'peak_pending': 0, 'capture_start': None, 'capture_end': None}
        self.watermark = None

    def expire(self, now):
        while self.pending:
            key, p = next(iter(self.pending.items()))
            if now-p.last_seen < self.timeout: break
            self.pending.pop(key)
            self.services[p.service]['pending_expired'] += 1

    def feed(self, ts, link, frame):
        s = self.stats
        s['capture_start'] = ts if s['capture_start'] is None else min(ts, s['capture_start'])
        s['capture_end'] = ts if s['capture_end'] is None else max(ts, s['capture_end'])
        if self.watermark is not None and ts < self.watermark:
            s['timestamp_regressions'] += 1
        self.watermark = ts if self.watermark is None else max(ts, self.watermark)
        self.expire(self.watermark)
        p, reason = decode(link, frame)
        if p is None:
            s['ignored'][reason] += 1
            return
        s['decoded_tcp'] += 1
        if self.scope:
            match, reason = self.scope.classify(p, self.watermark)
            if match is None:
                s['ignored'][reason] += 1
                return
            service, incoming, toward_server = match
            if service not in self.services:
                self.services[service] = new_service()
                self.samples[service] = []
        else:
            src_service = p.sport in self.ports and (not self.local_ips or p.src in self.local_ips)
            dst_service = p.dport in self.ports and (not self.local_ips or p.dst in self.local_ips)
            if src_service == dst_service:
                s['ignored']['ambiguous_service' if src_service else 'other_port'] += 1
                return
            incoming = toward_server = dst_service
            service = p.dport if dst_service else p.sport
        m = self.services[service]
        m['packets'] += 1
        m[f'ipv{p.family}_packets'] += 1
        m['incoming_packets' if incoming else 'outgoing_packets'] += 1
        m['payload_wire_bytes'] += p.payload_wire
        m['payload_captured_bytes'] += p.payload_captured
        signal = self.observe_tcp(p, service, toward_server, ts)
        if self.packet_log is not None:
            self.packet_log.observe(ts, service, incoming, p, signal)

    def observe_tcp(self, p, service, toward_server, ts):
        m = self.services[service]
        syn, ack, rst, fin = (bool(p.flags & x) for x in (2, 16, 4, 1))
        m['rst_packets'] += int(rst)
        m['fin_packets'] += int(fin)
        key = (p.src, p.sport, p.dst, p.dport) if toward_server else (p.dst, p.dport, p.src, p.sport)
        if rst:
            self.pending.pop(key, None)
            return 'rst_packets'
        if toward_server and syn and not ack:
            prev = self.pending.get(key)
            if prev is not None and prev.seq == p.seq:
                m['syn_retransmissions'] += 1
                prev.retried = True
                prev.last_seen = self.watermark
                self.pending.move_to_end(key)
                return 'syn_retransmissions'
            if prev is not None:
                self.pending.pop(key)
                self.services[prev.service]['pending_evicted'] += 1
            if len(self.pending) >= self.max_flows:
                _, evicted = self.pending.popitem(last=False)
                self.services[evicted.service]['pending_evicted'] += 1
            self.pending[key] = Pending(ts, p.seq, service, self.watermark)
            m['syn_attempts_observed'] += 1
            self.stats['peak_pending'] = max(self.stats['peak_pending'], len(self.pending))
        elif not toward_server and syn and ack:
            prev = self.pending.get(key)
            if prev is None or p.ack != (prev.seq+1) % (2**32) or ts < prev.ts:
                m['syn_ack_unmatched'] += 1
                return 'syn_ack_unmatched'
            self.pending.pop(key)
            m['syn_ack_matched'] += 1
            # This interval is observed at the tap, not network RTT.
            if not prev.retried and len(self.samples[service]) < self.max_samples:
                self.samples[service].append((ts-prev.ts)*1000)
            else:
                m['timing_samples_omitted'] += 1

    def report(self, capture):
        pending = collections.Counter(p.service for p in self.pending.values())
        services = []
        entries = self.services.items()
        if self.scope:
            capture['scope'] = self.scope.metadata()
            entries = sorted(entries, key=lambda row: (row[0].direction, row[0].port, row[0].address or ''))
        for service, source in entries:
            direction = 'inbound'
            if isinstance(service, Service):
                direction = service.direction
                m = dict(source, port=service.port, direction=direction, pending_at_end=pending[service])
                if service.address is not None:
                    m['address'] = service.address
            else:
                m = dict(source, port=service, pending_at_end=pending[service])
            m['syn_to_syn_ack_ms'] = quantiles(self.samples[service])
            profile = self.profiles.get((direction, m['port']), self.profiles.get((None, m['port'])))
            if profile:
                profile.apply(m)
            services.append(m)
        s = dict(self.stats, ignored=dict(self.stats['ignored']))
        warnings = []
        if self.packet_log and self.packet_log.overflow:
            warnings.append('per-source observation limit reached')
        if s['packet_limit_reached']: warnings.append('packet limit reached; observation may be partial')
        if s['capture_truncated_packets']: warnings.append('snaplen truncated some packets; wire byte counters are header estimates')
        if s['timestamp_regressions']: warnings.append('capture timestamps are not monotonic')
        if capture.get('error'): warnings.append(capture['error'])
        if capture.get('kernel_drops', 0): warnings.append('tcpdump reported kernel drops')
        if capture.get('kernel_drop_count_unavailable'): warnings.append('kernel drop count unavailable')
        if any(m['pending_evicted'] for m in services): warnings.append('pending state limit or tuple reuse caused evictions')
        if any(m['timing_samples_omitted'] for m in services): warnings.append('latency samples omitted after retransmissions or sample cap')
        if s['ignored'].get('egress_service_limit') or (self.scope and self.scope.egress_evicted):
            warnings.append('egress service or flow capacity reached; observation is partial')
        if not any(m['packets'] for m in services): warnings.append('no unambiguous configured service packets observed')
        report = {'schema_version': 2, 'version': VERSION, 'capture': capture, 'stats': s,
                  'updated_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
                  'services': services, 'warnings': warnings,
                  'observation_status': 'error' if capture.get('error') else ('limited' if warnings else 'observed'),
                  'interpretation': 'Observed TCP transport only; not application availability, identity or SLA. No packet payload is retained.'}
        if self.packet_log is not None:
            report['packet_log'] = self.packet_log.report(services, s, capture)
        return report


def run_stream(stream, mon, max_packets):
    for ts, link, frame in read_pcap(stream, mon.stats, max_packets):
        mon.feed(ts, link, frame)


def live_capture(args, mon, capture):
    # No shell, promiscuous mode, DNS, on-disk PCAP, or system configuration changes.
    filt = (mon.scope.capture_filter if mon.scope else
            'tcp and (' + ' or '.join(f'port {p}' for p in sorted(set(args.service_port))) + ')')
    if filt is None:
        capture['scope_empty'] = True
        return
    if mon.scope and mon.scope.selected_port:
        filt = f'({filt}) and port {mon.scope.selected_port}'
    cmd = [args.tcpdump, '-i', args.live, '-p', '-nn', '-U', '-s', str(args.snaplen),
           '-c', str(args.max_packets), '-w', '-', filt]
    started = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={**os.environ, 'LC_ALL': 'C'})
    tail = bytearray()
    timed_out = threading.Event()
    def drain():
        while True:
            chunk = proc.stderr.read(4096)
            if not chunk: return
            tail.extend(chunk)
            if len(tail) > 16384: del tail[:-16384]
    def stop():
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError): proc.send_signal(signal.SIGINT)
    def deadline():
        timed_out.set()
        stop()
    def force_stop():
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError): proc.kill()
    thread = threading.Thread(target=drain, daemon=True)
    timer = threading.Timer(args.duration, deadline)
    killer = threading.Timer(args.duration+3, force_stop)
    try:
        thread.start()
        timer.start(); killer.start()
        run_stream(proc.stdout, mon, args.max_packets)
    except CaptureError as exc:
        capture['error'] = str(exc)
    finally:
        timer.cancel(); killer.cancel()
        if proc.poll() is None: stop()
        try: proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait(timeout=3)
        proc.stdout.close()
        if thread.ident is not None:
            thread.join(timeout=3)
        proc.stderr.close()
        capture['elapsed_seconds'] = round(time.monotonic() - started, 3)
        capture['tcpdump_exit_code'] = proc.returncode
        capture['time_limit_reached'] = timed_out.is_set()
        # Report known diagnostics and numeric loss counts without copying stderr.
        import re
        match = re.search(rb'(\d+) packets? dropped by kernel', tail)
        if match: capture['kernel_drops'] = int(match.group(1))
        if proc.returncode != 0:
            stderr = tail.lower()
            if any(reason in stderr for reason in (b"don't have permission", b'permission denied',
                                                   b'operation not permitted')):
                capture['error'] = 'tcpdump lacks permission to capture on this interface'
            elif b'no such device' in stderr:
                capture['error'] = 'tcpdump could not find the requested capture interface'
            elif 'linktype' not in mon.stats or 'error' not in capture:
                capture['error'] = f'tcpdump exited with code {proc.returncode} before capture completed'
        elif not match:
            capture['kernel_drop_count_unavailable'] = True


def atomic_json(path, report):
    path = Path(path)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as fp:
        temp = Path(fp.name)
        try:
            json.dump(report, fp, indent=2, ensure_ascii=False, allow_nan=False)
            fp.write('\n'); fp.flush(); os.fsync(fp.fileno())
            os.replace(temp, path)
        finally:
            with contextlib.suppress(FileNotFoundError): temp.unlink()


def bounded(lo, hi):
    def validate(x):
        try: val = int(x)
        except ValueError: raise argparse.ArgumentTypeError('integer required')
        if not lo <= val <= hi: raise argparse.ArgumentTypeError(f'expected {lo}..{hi}')
        return val
    return validate


def parse_profile(value):
    fields = value.split(':')
    direction = fields.pop(0) if len(fields) == 6 else None
    error = ('expected [inbound:|outbound:]PORT:MIN_SAMPLES:MIN_ACK_PERCENT:'
             'MAX_P95_MS:MAX_RST_PERCENT; use - to disable a threshold')
    if len(fields) != 5 or direction not in (None, 'inbound', 'outbound'):
        raise argparse.ArgumentTypeError(error)
    try:
        port = bounded(1, 65535)(fields[0])
        minimum = bounded(1, 100000)(fields[1])
        thresholds = [None if field == '-' else float(field) for field in fields[2:]]
    except (ValueError, argparse.ArgumentTypeError) as exc:
        raise argparse.ArgumentTypeError(error) from exc
    if all(t is None for t in thresholds):
        raise argparse.ArgumentTypeError('enable at least one profile threshold')
    for threshold, limit in zip(thresholds, (100, 3600000, 100)):
        if threshold is not None and not 0 <= threshold <= limit:
            raise argparse.ArgumentTypeError('expected thresholds from 0 to 100 percent or 3600000 ms')
    return (direction, port), Profile(minimum, *thresholds)


def parse_network(value):
    try:
        network = ipaddress.ip_network(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if getattr(network.network_address, 'scope_id', None) is not None:
        raise argparse.ArgumentTypeError('CIDR must not include an IPv6 zone ID')
    return network


def collect_report(args, profiles, previous_scope):
    capture = {'mode': 'live' if args.live else 'offline',
               'limits': {'max_packets': args.max_packets, 'max_pending_handshakes': args.max_flows,
                          'max_latency_samples_per_port': args.max_samples,
                          'pending_timeout_seconds': args.pending_timeout}}
    if args.live:
        capture['limits'].update(duration_seconds=args.duration, requested_snaplen=args.snaplen)
        capture['continuous'] = args.repeat
    scope = None
    if args.auto:
        try:
            scope = discover(args.live, args.local_ip, args.exclude_net, args.exclude_port,
                             args.egress, args.max_flows)
            scope.selected_port = getattr(args, 'selected_port', None)
            if scope.selected_port:
                scope.listeners = {key: value for key, value in scope.listeners.items()
                                   if value.port == scope.selected_port}
            scope.retain_egress_flows(previous_scope, time.time())
        except ScopeError as exc:
            capture['error'] = str(exc)
    mon = Monitor(args.service_port, args.max_flows, args.max_samples, args.pending_timeout,
                  args.local_ip, scope=scope, profiles=profiles, packet_log_limit=args.packet_log,
                  duration=args.duration)
    if 'error' not in capture:
        try:
            if args.live:
                live_capture(args, mon, capture)
            elif args.pcap and args.pcap != '-':
                with open(args.pcap, 'rb') as fp:
                    run_stream(fp, mon, args.max_packets)
            else:
                run_stream(sys.stdin.buffer, mon, args.max_packets)
        except (CaptureError, OSError, subprocess.SubprocessError) as exc:
            capture['error'] = str(exc)
        except CaptureTerminated:
            capture.update(error='interrupted by SIGTERM', interrupted=True, signal=signal.SIGTERM)
        except KeyboardInterrupt:
            capture.update(error='interrupted by user', interrupted=True, signal=signal.SIGINT)
    capture['stop_reason'] = ('error' if capture.get('error') else
                              'packet_limit' if mon.stats['packet_limit_reached'] else
                              'time_limit' if capture.get('time_limit_reached') else
                              'empty_scope' if capture.get('scope_empty') else 'end_of_stream')
    return mon.report(capture), scope


def add_capture_options(p, *, require_service_mode=True, default_duration=300):
    services = p.add_mutually_exclusive_group(required=require_service_mode)
    services.add_argument('--service-port', type=bounded(1,65535), action='append', default=[],
                          help='explicit TCP service port; repeatable')
    services.add_argument('--auto', action='store_true',
                          help='discover local TCP listeners on the live Linux interface using ip and ss')
    p.add_argument('--local-ip', type=ipaddress.ip_address, action='append', default=[], help='optional local service address; repeatable')
    p.add_argument('--egress', action='store_true',
                   help='with --auto, also observe locally initiated TCP to global IP addresses')
    p.add_argument('--exclude-net', type=parse_network, metavar='CIDR', action='append', default=[],
                   help='with --auto, omit TCP involving this network; repeatable')
    p.add_argument('--exclude-port', type=bounded(1,65535), metavar='PORT', action='append', default=[],
                   help='with --auto, omit TCP involving this port; repeatable')
    p.add_argument('--profile', type=parse_profile, metavar='[DIRECTION:]PORT:MIN_SAMPLES:MIN_ACK_PCT:MAX_P95_MS:MAX_RST_PCT',
                   action='append', default=[], help='diagnostic thresholds per port and optional direction; repeatable')
    p.add_argument('--duration', type=bounded(1,3600), default=default_duration,
                   help=f'capture window in seconds (default: {default_duration})')
    p.add_argument('--snaplen', type=bounded(96,4096), default=128)
    p.add_argument('--max-packets', type=bounded(1,5_000_000), default=100_000)
    p.add_argument('--max-flows', type=bounded(1,100_000), default=10_000, help='maximum pending TCP handshakes')
    p.add_argument('--max-samples', type=bounded(1,10_000), default=4096, help='maximum latency samples per port')
    p.add_argument('--pending-timeout', type=bounded(1,600), default=60)
    p.add_argument('--packet-log', type=bounded(0, 1000), default=0, metavar='COUNT',
                   help='keep this many recent TCP packet headers in the report (0 disables)')
    p.add_argument('--tcpdump', default='tcpdump')


def validate_options(p, a):
    if a.live and a.pcap: p.error('choose either PCAP or --live')
    if a.json_path and a.pcap and a.pcap != '-':
        src, dst = Path(a.pcap), Path(a.json_path)
        if src.resolve() == dst.resolve() or (src.exists() and dst.exists() and os.path.samefile(src, dst)):
            p.error('report path must differ from input PCAP')
    if len(set(a.service_port)) > 64: p.error('maximum 64 distinct ports')
    if a.live and (a.live.startswith('-') or '\x00' in a.live): p.error('invalid interface')
    if a.auto and not a.live: p.error('--auto requires --live IFACE')
    if (a.egress or a.exclude_net or a.exclude_port) and not a.auto:
        p.error('--egress, --exclude-net and --exclude-port require --auto')
    if len(set(a.exclude_net)) > 64 or len(set(a.exclude_port)) > 64:
        p.error('maximum 64 distinct excluded networks and 64 distinct excluded ports')
    if a.repeat and not (a.live and a.json_path): p.error('--repeat requires --live and --json')
    profiles = {}
    for key, profile in a.profile:
        direction, port = key
        if key in profiles: p.error(f'duplicate profile for {direction or "any direction"} port {port}')
        if direction == 'outbound' and not a.egress: p.error('outbound profiles require --egress')
        if a.service_port and port not in a.service_port: p.error(f'profile port {port} is not monitored')
        profiles[key] = profile
    return profiles


def run_capture(a, profiles, *, on_report=None):
    previous_handler = None
    if a.live and threading.current_thread() is threading.main_thread():
        previous_handler = signal.signal(signal.SIGTERM, terminate_capture)
    scope = None
    try:
        while True:
            started = time.monotonic()
            controls = getattr(a, 'controls', None)
            if controls:
                a.live, a.selected_port = controls.selection()
            report, scope = collect_report(a, profiles, scope)
            if controls:
                controls.publish(report)
            if a.json_path:
                try: atomic_json(a.json_path, report)
                except OSError as exc:
                    print(f'Cannot write report: {exc}', file=sys.stderr)
                    return 2
            if on_report is None:
                print(json.dumps(report, indent=None if a.repeat else 2, ensure_ascii=False, allow_nan=False), flush=True)
            else:
                on_report(report)
            capture = report['capture']
            if capture.get('error'):
                return 128 + capture['signal'] if capture.get('interrupted') else 2
            if not a.repeat:
                return 0
            remaining = a.duration - (time.monotonic() - started)
            if remaining > 0:
                time.sleep(remaining)
    except CaptureTerminated:
        return 128 + signal.SIGTERM
    except KeyboardInterrupt:
        return 128 + signal.SIGINT
    finally:
        if previous_handler is not None:
            signal.signal(signal.SIGTERM, previous_handler)


def main(argv=None):
    p = argparse.ArgumentParser(
        prog='checker-sentinel monitor', description='Passive TCP service monitor',
        epilog='Anomaly profiles use percentages and milliseconds. MIN_SAMPLES is the minimum '
               'number of latency samples for P95 or observed SYN attempts for the other thresholds. '
               'The ACK percentage uses all observed attempts in the window. Use - to disable a threshold.',
    )
    p.add_argument('pcap', nargs='?', help='classic PCAP file or - (stdin)')
    p.add_argument('--live', metavar='IFACE')
    add_capture_options(p)
    p.add_argument('--json', dest='json_path')
    p.add_argument('--repeat', action='store_true', help='refresh --json after each bounded live window')
    p.add_argument('--version', action='version', version=VERSION)
    args = p.parse_args(argv)
    return run_capture(args, validate_options(p, args))


if __name__ == '__main__':
    sys.exit(main())
