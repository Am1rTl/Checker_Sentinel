"""Per-listener TCP admission based on local connection history."""
import argparse
import asyncio
import ipaddress
import json
import signal
import sys
import time
from collections import Counter, deque
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path

from .service_monitor import atomic_json, bounded


BACKEND_TIMEOUT = 5
RECENT_EVENT_LIMIT = 100
COUNT_KEYS = ('accepted', 'forwarded', 'blocked', 'would_block', 'disconnected',
              'overload', 'idle', 'errors', 'backend_connect_errors', 'relay_errors')


class Detector:
    def __init__(self, start, period, rounds, limit=4096):
        self.start, self.period, self.rounds = start, period, rounds
        self.limit = limit
        self.required_rounds = (rounds * 4 + 4) // 5
        self.bins = {}
        self.overflow = False

    def record(self, addr, now):
        # Only count connections with data in both directions.
        n = int((now - self.start) // self.period)
        if not 0 <= n < self.rounds:
            return
        if addr not in self.bins and len(self.bins) >= self.limit:
            self.overflow = True
            return
        self.bins[addr] = self.bins.get(addr, 0) | (1 << n)

    def candidates(self):
        return {ip for ip, mask in self.bins.items()
                if mask.bit_count() >= self.required_rounds}


class Gate:
    def __init__(self, args):
        self.args = args
        self.started = time.monotonic()
        self.detector = Detector(self.started, args.period, args.rounds)
        self.allowed = set(args.checker)
        self.mode = args.mode if self.allowed else 'learn'
        self.stats = Counter()
        self.events = deque(maxlen=RECENT_EVENT_LIMIT)
        self.bytes = Counter()
        self.active = 0
        self.clients = {}
        self.stopping = False

    def freeze(self):
        found = self.detector.candidates()
        if not self.detector.overflow and found:
            self.allowed = found
            self.mode = self.args.mode
            if self.mode == 'enforce':
                for task, peer in list(self.clients.items()):
                    if peer[0] not in self.allowed:
                        task.cancel()
                        self.stats['disconnected'] += 1
                        self.record_event('disconnected', 'source_not_allowlisted_after_learning', peer)
        else:
            self.mode = 'observe'

    def record_event(self, action, reason, peer):
        self.events.appendleft({
            'timestamp': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
            'action': action,
            'reason': reason,
            'client': {'address': peer[0], 'port': peer[1]},
        })

    def snapshot(self):
        detector = self.detector
        now = time.monotonic()
        learning = None
        if detector.period is not None:
            elapsed = max(0, now - detector.start)
            learning = {
                'period_seconds': detector.period,
                'rounds_total': detector.rounds,
                'rounds_completed': min(detector.rounds, int(elapsed // detector.period)),
                'rounds_required': detector.required_rounds,
                'source_limit': detector.limit,
                'sources_seen': len(detector.bins),
                'max_rounds_seen': max((mask.bit_count() for mask in detector.bins.values()), default=0),
                'fallback_reason': None,
            }
            if self.mode == 'observe':
                learning['fallback_reason'] = 'source_limit' if detector.overflow else 'no_candidates'
        return {
            'kind': 'gate',
            'schema_version': 1,
            'updated_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'report_interval_seconds': getattr(self.args, 'report_interval', 30),
            'status': 'stopped' if self.stopping else 'running',
            'uptime_seconds': int(now - self.started),
            'mode': self.mode,
            'requested_mode': self.args.mode,
            'listen': {'address': self.args.listen, 'port': self.args.port},
            'backend': {'address': self.args.backend, 'port': self.args.target},
            'active': self.active,
            'counts': {key: self.stats[key] for key in COUNT_KEYS},
            'events': list(self.events),
            'bytes': {key: self.bytes[key] for key in ('client_to_backend', 'backend_to_client')},
            'allowed': sorted(self.allowed),
            'overflow': detector.overflow,
            'rounds_seen': {ip: detector.bins[ip].bit_count() for ip in sorted(self.allowed)
                            if ip in detector.bins},
            'learning': learning,
            'limits': {'capacity': self.args.capacity, 'idle_seconds': self.args.idle,
                       'backend_timeout_seconds': BACKEND_TIMEOUT},
        }

    async def handle(self, reader, writer):
        if self.stopping:
            writer.close()
            return
        peer = writer.get_extra_info('peername')
        addr = peer[0]
        self.stats['accepted'] += 1
        if self.mode in ('shadow', 'enforce') and addr not in self.allowed:
            if self.mode == 'enforce':
                self.stats['blocked'] += 1
                self.record_event('blocked', 'source_not_allowlisted', peer)
                writer.close()
                return
            self.stats['would_block'] += 1
            self.record_event('would_block', 'source_not_allowlisted', peer)
        if self.active >= self.args.capacity:
            self.stats['overload'] += 1
            self.record_event('overload', 'capacity_limit', peer)
            writer.close()
            return
        self.active += 1
        self.clients[asyncio.current_task()] = peer
        upstream = None
        tasks = []
        seen = set()
        last = time.monotonic()
        interrupted = False

        async def pump(src, dst, direction):
            nonlocal last
            while True:
                data = await src.read(65536)
                if not data:
                    dst.write_eof()
                    return
                dst.write(data)
                await dst.drain()
                self.bytes[direction] += len(data)
                last = time.monotonic()
                if self.mode == 'learn' and direction not in seen:
                    seen.add(direction)
                    if len(seen) == 2:
                        self.detector.record(addr, last)

        try:
            remote, upstream = await asyncio.wait_for(
                asyncio.open_connection(self.args.backend, self.args.target), BACKEND_TIMEOUT)
            self.stats['forwarded'] += 1
            tasks = [asyncio.create_task(pump(reader, upstream, 'client_to_backend')),
                     asyncio.create_task(pump(remote, writer, 'backend_to_client'))]
            pending = set(tasks)
            while pending:
                remaining = self.args.idle - (time.monotonic() - last)
                if remaining <= 0:
                    self.stats['idle'] += 1
                    self.record_event('idle', 'idle_timeout', peer)
                    interrupted = True
                    break
                done, pending = await asyncio.wait(pending, timeout=remaining,
                                                   return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
        except asyncio.CancelledError:
            interrupted = True
            raise
        except (OSError, asyncio.TimeoutError) as exc:
            self.stats['errors'] += 1
            if upstream is None:
                self.stats['backend_connect_errors'] += 1
                reason = ('backend_connect_timeout' if isinstance(exc, asyncio.TimeoutError)
                          else 'backend_connect_failed')
                self.record_event('backend_connect_error', reason, peer)
            else:
                self.stats['relay_errors'] += 1
                self.record_event('relay_error', 'relay_io_error', peer)
        finally:
            self.active -= 1
            self.clients.pop(asyncio.current_task(), None)
            for task in tasks:
                task.cancel()
            for connection in (writer, upstream):
                if connection is None:
                    continue
                if interrupted:
                    connection.transport.abort()
                else:
                    connection.close()
            await asyncio.gather(*tasks, return_exceptions=True)


async def serve(args):
    gate = Gate(args)
    server = await asyncio.start_server(gate.handle, args.listen, args.port)
    gate.detector.start = gate.started = time.monotonic()
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    transition = None
    handles_sigterm = False
    reported = False

    def report(*, required=False):
        snapshot = gate.snapshot()
        if args.stats_file is not None:
            try:
                atomic_json(args.stats_file, snapshot)
            except OSError as exc:
                if required:
                    raise
                print(f'checker-sentinel gate: cannot write statistics: {exc}', file=sys.stderr)
        print(json.dumps(snapshot), flush=True)

    def freeze():
        gate.freeze()
        report()

    async with server:
        try:
            report(required=True)
            reported = True
            with suppress(NotImplementedError):
                loop.add_signal_handler(signal.SIGTERM, stop.set)
                handles_sigterm = True
            if gate.mode == 'learn':
                remaining = gate.started + args.period * args.rounds - time.monotonic()
                transition = loop.call_later(max(0, remaining), freeze)
            while not stop.is_set():
                try:
                    await asyncio.wait_for(stop.wait(), timeout=args.report_interval)
                except asyncio.TimeoutError:
                    report()
        finally:
            if transition is not None:
                transition.cancel()
            gate.stopping = True
            server.close()
            clients = tuple(gate.clients)
            for task in clients:
                task.cancel()
            await asyncio.gather(*clients, return_exceptions=True)
            if handles_sigterm:
                loop.remove_signal_handler(signal.SIGTERM)
            if reported:
                report()


def ip(s):
    return str(ipaddress.ip_address(s))


def run(argv):
    p = argparse.ArgumentParser(
        prog='checker-sentinel gate',
        description='Proxy one TCP service and report connection decisions.',
        epilog='The first bidirectional exchange on a connection counts toward one round. '
               'The allowlist requires marks in at least 80% of rounds.',
    )
    port = bounded(1, 65535)
    p.add_argument('--listen', type=ip, default='127.0.0.1', help='listener IP (default: 127.0.0.1)')
    p.add_argument('--port', type=port, required=True, help='listener TCP port')
    p.add_argument('--backend', type=ip, default='127.0.0.1', help='backend IP (default: 127.0.0.1)')
    p.add_argument('--target', type=port, required=True, help='backend TCP port')
    p.add_argument('--checker', action='append', type=ip, default=[], help='static allowed IP; repeatable')
    p.add_argument('--mode', choices=['shadow', 'enforce'], default='shadow',
                   help='log allowlist misses in shadow (default) or reject them in enforce')
    p.add_argument('--period', type=bounded(1, 86400), help='learning round length in seconds')
    p.add_argument('--rounds', type=bounded(5, 120), default=10, help='learning rounds (default: 10)')
    p.add_argument('--capacity', type=bounded(1, 65535), default=512,
                   help='maximum concurrent relays, including upstream connections in progress (default: 512)')
    p.add_argument('--idle', type=bounded(1, 86400), default=120, help='idle timeout in seconds (default: 120)')
    p.add_argument('--stats-file', type=Path, metavar='PATH', help='write an atomic snapshot for stats PATH')
    p.add_argument('--report-interval', type=bounded(1, 3600), default=30,
                   help='seconds between reports (default: 30)')
    args = p.parse_args(argv)
    if bool(args.checker) == bool(args.period):
        p.error('Specify either --period SECONDS or one or more --checker IP')
    if args.target == args.port or ipaddress.ip_address(args.backend).is_unspecified:
        p.error('Use a distinct backend port and a specific backend address')
    with suppress(KeyboardInterrupt):
        asyncio.run(serve(args))
