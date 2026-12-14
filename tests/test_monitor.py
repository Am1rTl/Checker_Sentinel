import contextlib
import io
import ipaddress
import json
import os
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from checker_sentinel import service_monitor as m
from checker_sentinel import auto_scope

CLIENT='192.0.2.1'; SERVER='192.0.2.2'; PORT=31337


def frame(src=CLIENT,dst=SERVER,sport=40000,dport=PORT,seq=100,ack=0,flags=2,payload=b'',ipv6=False):
    tcp=struct.pack('!HHIIBBHHH',sport,dport,seq,ack,0x50,flags,1024,0,0)+payload
    if ipv6:
        src,dst=ipaddress.ip_address(src).packed,ipaddress.ip_address(dst).packed
        ip=struct.pack('!IHBB',6<<28,len(tcp),6,64)+src+dst
        proto=b'\x86\xdd'
    else:
        ip=struct.pack('!BBHHHBBH',0x45,0,20+len(tcp),0,0,64,6,0)+ipaddress.ip_address(src).packed+ipaddress.ip_address(dst).packed
        proto=b'\x08\x00'
    return b'\x00'*12+proto+ip+tcp


def pcap(records, *, endian='<',nano=False,link=1,snap=65535):
    magic=0xa1b23c4d if nano else 0xa1b2c3d4
    out=bytearray(struct.pack(endian+'IHHIIII',magic,2,4,0,0,snap,link))
    for i, record in enumerate(records):
        data,original = record if isinstance(record,tuple) else (record,len(record))
        out.extend(struct.pack(endian+'IIII',i,0,len(data),original)+data)
    return bytes(out)


class AutoMonitorTests(unittest.TestCase):
    def test_inventory_expands_only_matching_interfaces_and_address_families(self):
        ipv4 = '10.7.0.10'
        ipv6 = '2001:db8:7::10'
        interfaces = [
            {'ifname': 'lan0', 'addr_info': [{'family': 'inet', 'local': ipv4},
                                          {'family': 'inet6', 'local': ipv6}]},
            {'ifname': 'lan1', 'addr_info': [{'family': 'inet', 'local': '10.8.0.10'}]},
            {'ifname': 'lo', 'addr_info': [{'family': 'inet', 'local': '127.0.0.1'}]},
        ]
        ipv4_listeners = '\n'.join([
            'LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*',
            'LISTEN 0 128 0.0.0.0%lan1:8081 0.0.0.0:*',
            'LISTEN 0 128 127.0.0.1:8000 0.0.0.0:*',
            'LISTEN 0 128 10.8.0.10:8001 0.0.0.0:*',
            f'LISTEN 0 128 {ipv4}:5432 0.0.0.0:*',
        ])
        ipv6_listeners = '\n'.join([
            'LISTEN 0 128 *:443 *:* ino:100 v6only:0',
            'LISTEN 0 128 [::]:8443 [::]:* ino:101 v6only:1',
        ])
        with mock.patch.object(auto_scope, 'inventory', side_effect=[json.dumps(interfaces),
                                                                     ipv4_listeners, ipv6_listeners]):
            scope = auto_scope.discover('lan0', [], [], [5432], True, 100)
        self.assertEqual({(service.address, service.port) for service in scope.listeners.values()},
                         {(ipv4, 8080), (ipv4, 443), (ipv6, 443), (ipv6, 8443)})
        self.assertIn('not (net 127.0.0.0/8 or net ::1/128 or port 5432)', scope.capture_filter)

    def test_scope_keeps_local_replies_and_tracked_public_egress_separate(self):
        local = '10.7.0.10'
        host = ipaddress.ip_address(local)
        local_alias = ipaddress.ip_address('172.21.1.1')
        excluded = ipaddress.ip_network('9.9.9.0/24')
        scope = auto_scope.AutoScope('lan0', [host], [host, local_alias], [(host, 80)],
                                     excluded_nets=[excluded], excluded_ports=[6432], egress=True)
        monitor = m.Monitor([], scope=scope)
        frames = [
            frame('10.7.0.9', local, 41000, 80),
            frame(local, '10.7.0.9', 80, 41000, flags=18, ack=101),
            frame(local, '8.8.8.8', 42000, 80),
            frame('8.8.8.8', local, 80, 42000, flags=18, ack=101),
            frame('8.8.8.8', local, 80, 42000, flags=16, payload=b'reply'),
            frame('8.8.8.8', local, 80, 42001, flags=18, ack=101),
            frame(local, '10.8.0.10', 43000, 80),
            frame(local, '10.8.0.10', 43001, 5432),
            frame(local, '8.8.8.8', 43002, 6432),
            frame(local, '9.9.9.9', 43003, 8443),
            frame(str(local_alias), local, 43004, 80),
        ]
        m.run_stream(io.BytesIO(pcap(frames)), monitor, 100)
        report = monitor.report({'mode': 'live'})
        inbound, egress = report['services']
        self.assertEqual((inbound['direction'], inbound['address'], inbound['port']), ('inbound', local, 80))
        self.assertEqual((egress['direction'], egress['port']), ('outbound', 80))
        self.assertNotIn('address', egress)
        self.assertEqual(inbound['syn_ack_matched'], 1)
        self.assertEqual(egress['syn_ack_matched'], 1)
        self.assertEqual((inbound['incoming_packets'], inbound['outgoing_packets']), (1, 1))
        self.assertEqual((egress['incoming_packets'], egress['outgoing_packets']), (2, 1))
        self.assertEqual(report['stats']['ignored'], {'unobserved_egress_flow': 1,
                         'outside_capture_scope': 3, 'excluded_port': 1, 'excluded_network': 1})

    def test_profiles_report_silent_services_and_insufficient_latency_samples(self):
        profiles = dict(m.parse_profile(value) for value in (
            '8080:2:95:25:-', '8081:1:95:100:100',
        ))
        monitor = m.Monitor([8080, 8081], profiles=profiles)
        monitor.feed(0, 1, frame(dport=8080, sport=40000))
        monitor.feed(1, 1, frame(dport=8080, sport=40001))
        monitor.feed(1, 1, frame(dport=8081))
        monitor.feed(1.05, 1, frame(SERVER, CLIENT, 8081, 40000, flags=18, ack=101))
        silent, healthy = monitor.report({'mode': 'offline'})['services']
        self.assertEqual(silent['pending_at_end'], 2)
        self.assertEqual(silent['anomalies'], [dict(metric='syn_ack_percent', value=0.0,
                                                  threshold=95.0, comparison='below')])
        self.assertEqual(silent['profile_observations']['syn_ack_p95_ms']['status'], 'insufficient_samples')
        self.assertNotIn('rst_percent', silent['profile_observations'])
        self.assertEqual(healthy['anomalies'], [])
        self.assertEqual(healthy['profile_observations']['syn_ack_p95_ms']['value'], 50.0)

    def test_repeat_can_count_data_on_an_egress_connection_opened_in_the_prior_window(self):
        local = ipaddress.ip_address('10.7.0.10')
        first_scope = auto_scope.AutoScope('lan0', [local], [local], [], egress=True)
        first_window = m.Monitor([], scope=first_scope)
        first_window.feed(1, 1, frame(str(local), '8.8.8.8', 45001, 443))
        first_window.feed(2, 1, frame('8.8.8.8', str(local), 443, 45001, flags=18, ack=101))

        second_scope = auto_scope.AutoScope('lan0', [local], [local], [], egress=True)
        second_scope.retain_egress_flows(first_scope, 3)
        second_window = m.Monitor([], scope=second_scope)
        second_window.feed(4, 1, frame(str(local), '8.8.8.8', 45001, 443, flags=16, payload=b'a'))
        service, = second_window.report({'mode': 'live'})['services']
        self.assertEqual((service['direction'], service['port']), ('outbound', 443))
        self.assertEqual(service['syn_attempts_observed'], 0)
        self.assertEqual(service['payload_wire_bytes'], 1)

    def test_repeat_waits_after_early_report_and_stops_on_capture_error(self):
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stdout(io.StringIO()) as output:
            path = Path(td) / 'monitor.json'
            reports = [{'capture': {'scope_empty': True}}, {'capture': {'error': 'capture failed'}}]
            with mock.patch.object(m, 'collect_report', side_effect=[(report, None) for report in reports]), \
                 mock.patch.object(m.time, 'sleep') as sleep:
                result = m.main(['--live', 'dummy', '--auto', '--duration', '4', '--repeat', '--json', str(path)])
            self.assertEqual(result, 2)
            self.assertEqual([json.loads(line) for line in output.getvalue().splitlines()], reports)
            self.assertEqual(json.loads(path.read_text()), reports[-1])
            sleep.assert_called_once()
            self.assertGreater(sleep.call_args.args[0], 0)
            self.assertLessEqual(sleep.call_args.args[0], 4)


class MonitorTests(unittest.TestCase):
    def test_packet_log_bounds_metadata_and_counts_transport_signals(self):
        monitor = m.Monitor([PORT], packet_log_limit=4)
        monitor.feed(10, 1, frame(payload=b'secret body'))
        monitor.feed(11, 1, frame())
        monitor.feed(12, 1, frame(SERVER, CLIENT, PORT, 40000, flags=18, ack=101))
        monitor.feed(13, 1, frame(SERVER, CLIENT, PORT, 40001, flags=18, ack=101))
        monitor.feed(14, 1, frame(SERVER, CLIENT, PORT, 40002, flags=4, payload=b'secret body'))
        monitor.feed(15, 1, frame(dport=PORT + 1))

        report = monitor.report({'mode': 'offline'})
        log = report['packet_log']
        self.assertEqual(log['packets'], 5)
        self.assertEqual(log['flagged_packets'], 3)
        self.assertEqual(log['packets_per_second'], 1.0)
        self.assertEqual([event['score'] for event in log['items']], [1, 1, 0, 1])
        self.assertEqual([event['signal'] for event in log['items']],
                         ['rst_packets', 'syn_ack_unmatched', None, 'syn_retransmissions'])
        self.assertEqual(log['items'][0]['source'], {'address': SERVER, 'port': PORT})
        self.assertEqual(log['items'][0]['flags'], ['RST'])
        self.assertEqual(log['items'][0]['ip_bytes'], 51)
        self.assertNotIn('secret body', json.dumps(report))
        self.assertNotIn('packet_log', m.Monitor([PORT]).report({'mode': 'offline'}))

    def monitor(self,**kwargs): return m.Monitor([PORT],**kwargs)
    def report(self,mon): return mon.report({'mode':'offline'})
    def service(self,mon): return self.report(mon)['services'][0]
    def ingest(self,raw,mon=None,limit=1000):
        mon=mon or self.monitor(); m.run_stream(io.BytesIO(raw),mon,limit); return mon
    def reply(self, **kw):
        return frame(src=SERVER,dst=CLIENT,sport=PORT,dport=40000,seq=200,ack=101,flags=18,**kw)
    def test_pcap_endian_timestamp_formats(self):
        for endian in ('<','>'):
            for nano in (True,False):
                with self.subTest(endian=endian,nano=nano):
                    self.assertEqual(self.ingest(pcap([frame()],endian=endian,nano=nano)).stats['decoded_tcp'],1)
    def test_handshake(self):
        mon=self.monitor();mon.feed(1,1,frame());mon.feed(1.02,1,self.reply())
        s=self.service(mon); self.assertEqual(s['syn_attempts_observed'],1);self.assertEqual(s['syn_ack_matched'],1);self.assertEqual(s['syn_to_syn_ack_ms']['p50'],20.0)
    def test_wrap_ack(self):
        mon=self.monitor();mon.feed(1,1,frame(seq=0xffffffff));mon.feed(2,1,frame(src=SERVER,dst=CLIENT,sport=PORT,dport=40000,ack=0,flags=18))
        self.assertEqual(self.service(mon)['syn_ack_matched'],1)
    def test_bad_ack(self):
        mon=self.monitor();mon.feed(1,1,frame());mon.feed(2,1,frame(src=SERVER,dst=CLIENT,sport=PORT,dport=40000,ack=999,flags=18))
        s=self.service(mon);self.assertEqual(s['syn_ack_unmatched'],1);self.assertEqual(s['pending_at_end'],1)
    def test_retransmission_no_timing(self):
        mon=self.monitor();mon.feed(1,1,frame());mon.feed(2,1,frame());mon.feed(3,1,self.reply())
        s=self.service(mon);self.assertEqual(s['syn_retransmissions'],1);self.assertIsNone(s['syn_to_syn_ack_ms'])
    def test_reset(self):
        mon=self.monitor();mon.feed(1,1,frame());mon.feed(2,1,frame(flags=4));self.assertEqual(self.service(mon)['pending_at_end'],0);self.assertEqual(self.service(mon)['rst_packets'],1)
    def test_flow_limit(self):
        mon=self.monitor(max_flows=3)
        for i in range(100):mon.feed(i/100,1,frame(sport=40000+i))
        self.assertEqual(mon.stats['peak_pending'],3);self.assertEqual(self.service(mon)['pending_evicted'],97)
    def test_expire(self):
        mon=self.monitor(pending_timeout=2);mon.feed(1,1,frame());mon.feed(4,1,frame(sport=40001));self.assertEqual(self.service(mon)['pending_expired'],1)
    def test_tuple_reuse(self):
        mon=self.monitor();mon.feed(1,1,frame());mon.feed(2,1,frame(seq=900));self.assertEqual(self.service(mon)['syn_attempts_observed'],2);self.assertEqual(self.service(mon)['pending_evicted'],1)
    def test_non_monotonic_time(self):
        mon=self.monitor();mon.feed(3,1,frame());mon.feed(2,1,self.reply());self.assertEqual(mon.stats['timestamp_regressions'],1);self.assertIsNone(self.service(mon)['syn_to_syn_ack_ms'])
    def test_other_port(self):
        mon=self.ingest(pcap([frame(dport=80)]));self.assertEqual(self.service(mon)['packets'],0);self.assertEqual(mon.stats['ignored']['other_port'],1)
    def test_ambiguous_port(self):
        mon=self.ingest(pcap([frame(sport=PORT)]));self.assertEqual(mon.stats['ignored']['ambiguous_service'],1)
    def test_local_ip_resolves_ambiguity(self):
        mon=self.monitor(local_ips=[ipaddress.ip_address(SERVER)]);mon.feed(1,1,frame(sport=PORT));self.assertEqual(self.service(mon)['incoming_packets'],1)
    def test_ipv6(self):
        packet=frame(src='2001:db8::1',dst='2001:db8::2',ipv6=True)
        self.assertEqual(self.service(self.ingest(pcap([packet])))['ipv6_packets'],1)
    def test_ipv6_extension(self):
        f=bytearray(frame(src='2001:db8::1',dst='2001:db8::2',ipv6=True)); f[18:20]=struct.pack('!H',28);f[20]=0;f[54:54]=bytes([6,0])+b'\x00'*6
        self.assertEqual(self.service(self.ingest(pcap([bytes(f)])))['ipv6_packets'],1)
    def test_vlan_and_cooked(self):
        f=frame(); vlan=f[:12]+b'\x81\x00\x00\x01'+f[12:];sll=b'\x00'*14+b'\x08\x00'+f[14:];sll2=b'\x08\x00'+b'\x00'*18+f[14:]
        for link,data in ((1,vlan),(113,sll),(276,sll2),(101,f[14:]),(0,b'\x02\x00\x00\x00'+f[14:])):
            with self.subTest(link=link):self.assertEqual(self.ingest(pcap([data],link=link)).stats['decoded_tcp'],1)
    def test_short_loopback(self):
        self.assertEqual(self.ingest(pcap([b'\0'*4],link=0)).stats['decoded_tcp'],0)
    def test_fragment(self):
        f=bytearray(frame());f[20:22]=b'\x20\x00';self.assertEqual(self.ingest(pcap([bytes(f)])).stats['ignored']['fragment'],1)
    def test_snaplen_truncation(self):
        f=frame(payload=b'secret'*100);mon=self.ingest(pcap([(f[:64],len(f))],snap=64));s=self.service(mon)
        self.assertEqual(mon.stats['capture_truncated_packets'],1);self.assertEqual(s['payload_wire_bytes'],600);self.assertEqual(s['payload_captured_bytes'],10)
        self.assertNotIn('secret',json.dumps(self.report(mon)));self.assertNotIn(CLIENT,json.dumps(self.report(mon)))
    def test_short_tcp(self):
        f=frame();mon=self.ingest(pcap([(f[:40],len(f))]));self.assertEqual(mon.stats['ignored']['short_tcp'],1)
    def test_malformed_pcap(self):
        raw=pcap([])
        for bad in (b'',raw+b'abc',raw+struct.pack('<IIII',0,0,0xffffffff,0xffffffff),pcap([frame()])[:-1],raw+struct.pack('<IIII',0,1000000,0,0)):
            with self.subTest(length=len(bad)),self.assertRaises(m.CaptureError):self.ingest(bad)
    def test_bad_linktype(self):
        with self.assertRaises(m.CaptureError):self.ingest(pcap([],link=500))
    def test_packet_limit(self):
        mon=self.ingest(pcap([frame()]*5),limit=2);self.assertTrue(mon.stats['packet_limit_reached']);self.assertEqual(mon.stats['records'],2)
    def test_sample_limit(self):
        mon=self.monitor(max_samples=1)
        for i in range(2):mon.feed(i*2,1,frame());mon.feed(i*2+1,1,self.reply())
        s=self.service(mon);self.assertEqual(s['syn_to_syn_ack_ms']['n'],1);self.assertEqual(s['timing_samples_omitted'],1)
    def test_atomic_json(self):
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'report.json';m.atomic_json(out,{'ok':True});self.assertTrue(json.loads(out.read_text())['ok']);self.assertEqual(len(list(Path(td).iterdir())),1)
    def test_cli_partial_report_on_error(self):
        with tempfile.TemporaryDirectory() as td:
            src=Path(td)/'bad.pcap';src.write_bytes(pcap([frame()])+b'a');out=Path(td)/'report.json'
            run=subprocess.run([sys.executable,m.__file__,str(src),'--service-port',str(PORT),'--json',str(out)],capture_output=True,timeout=5)
            self.assertEqual(run.returncode,2);self.assertIn('error',json.loads(out.read_text())['capture'])
    def test_invalid_cli_and_no_firewall_option(self):
        for opt in (['--service-port','0'],['--service-port',str(PORT),'--max-flows','0'],['--service-port',str(PORT),'--nft']):
            run=subprocess.run([sys.executable,m.__file__,*opt],capture_output=True,timeout=5);self.assertEqual(run.returncode,2)
    def test_no_overwrite_input(self):
        with tempfile.TemporaryDirectory() as td:
            src=Path(td)/'capture.pcap'; raw=pcap([frame()]);src.write_bytes(raw)
            run=subprocess.run([sys.executable,m.__file__,str(src),'--service-port',str(PORT),'--json',str(src)],capture_output=True,timeout=5)
            self.assertEqual(run.returncode,2);self.assertEqual(src.read_bytes(),raw)
    def test_missing_tcpdump(self):
        run=subprocess.run([sys.executable,m.__file__,'--live','dummy','--service-port',str(PORT),'--tcpdump','/nonexistent/tcpdump'],capture_output=True,timeout=5)
        self.assertEqual(run.returncode,2);self.assertEqual(json.loads(run.stdout)['observation_status'],'error')
    @unittest.skipUnless(os.name == 'posix', 'POSIX executable stub required')
    def test_live_permission_error_reports_tcpdump_failure(self):
        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / 'tcpdump'
            stub.write_text("#!/bin/sh\necho 'capture refused: Permission denied (private diagnostic)' >&2\nexit 1\n")
            stub.chmod(0o700)
            run = subprocess.run([sys.executable, m.__file__, '--live', 'dummy', '--service-port',
                                  str(PORT), '--tcpdump', str(stub)], capture_output=True, text=True, timeout=5)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(json.loads(run.stdout)['capture']['error'],
                             'tcpdump lacks permission to capture on this interface')
            self.assertNotIn('private diagnostic', run.stdout)
    @unittest.skipUnless(os.name=='posix','POSIX executable stub required')
    def test_live_stub_drains_stderr(self):
        with tempfile.TemporaryDirectory() as td:
            stub=Path(td)/'tcpdump';stub.write_text('#!/usr/bin/env python3\nimport sys\nsys.stderr.buffer.write(b"x"*200000+b"\\n3 packets dropped by kernel\\n");sys.stderr.flush()\nsys.stdout.buffer.write('+repr(pcap([frame()]))+');sys.stdout.flush()\n');stub.chmod(0o700)
            run=subprocess.run([sys.executable,m.__file__,'--live','dummy','--service-port',str(PORT),'--tcpdump',str(stub),'--duration','3'],capture_output=True,timeout=8)
            self.assertEqual(run.returncode,0,run.stderr);report=json.loads(run.stdout);self.assertEqual(report['capture']['kernel_drops'],3);self.assertEqual(report['stats']['records'],1)
    @unittest.skipUnless(os.name == 'posix', 'POSIX subprocess signals required')
    def test_live_sigterm_reaps_tcpdump(self):
        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / 'tcpdump'
            ready = Path(td) / 'ready'
            stub.write_text('#!/usr/bin/env python3\nimport os,sys,time\n'
                            f'sys.stdout.buffer.write({pcap([])!r})\nsys.stdout.flush()\n'
                            f'with open({str(ready)!r}, "w") as fp: fp.write(str(os.getpid()))\n'
                            'time.sleep(30)\n')
            stub.chmod(0o700)
            command = [sys.executable, m.__file__, '--live', 'dummy', '--service-port',
                       str(PORT), '--tcpdump', str(stub)]
            with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  start_new_session=True) as monitor:
                try:
                    end = time.monotonic() + 5
                    while time.monotonic() < end and not (ready.exists() and ready.stat().st_size):
                        time.sleep(0.01)
                    child = int(ready.read_text())
                    monitor.send_signal(signal.SIGTERM)
                    stdout, stderr = monitor.communicate(timeout=5)
                    self.assertEqual(monitor.returncode, 128 + signal.SIGTERM, stderr)
                    self.assertTrue(json.loads(stdout)['capture']['interrupted'])
                    with self.assertRaises(ProcessLookupError):
                        os.kill(child, 0)
                finally:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(monitor.pid, signal.SIGKILL)
    @unittest.skipUnless(os.name=='posix','POSIX executable stub required')
    def test_live_timeout_stops_unresponsive_child(self):
        with tempfile.TemporaryDirectory() as td:
            stub=Path(td)/'tcpdump';stub.write_text('#!/usr/bin/env python3\nimport sys,signal,time\nsignal.signal(signal.SIGINT,signal.SIG_IGN)\nsys.stdout.buffer.write('+repr(pcap([]))+');sys.stdout.flush()\ntime.sleep(30)\n');stub.chmod(0o700)
            run=subprocess.run([sys.executable,m.__file__,'--live','dummy','--service-port',str(PORT),'--tcpdump',str(stub),'--duration','1'],capture_output=True,timeout=9)
            self.assertEqual(run.returncode,2);self.assertTrue(json.loads(run.stdout)['capture']['time_limit_reached'])

if __name__=='__main__':unittest.main()
