import contextlib
import http.client
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from checker_sentinel import watch
from checker_sentinel.dashboard import ADDRESS, DashboardServer


class DashboardTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.gate = base / 'gate.json'
        self.monitor = base / 'monitor.json'
        self.monitor.write_text('{not JSON}', encoding='utf-8')
        self.gate.write_text(json.dumps({
            'kind': 'gate',
            'schema_version': 1,
            'listen': {'address': '127.0.0.1', 'port': 8080},
            'counts': {'blocked': 1},
        }), encoding='utf-8')
        self.server = DashboardServer(0, [('gate', self.gate), ('monitor', self.monitor),
                                          ('monitor', base / 'missing.json')])
        thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': .01})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, path, *, host=None, method='GET'):
        connection = http.client.HTTPConnection(ADDRESS, self.server.server_port, timeout=2)
        try:
            headers = {'Host': host} if host else {}
            connection.request(method, path, headers=headers)
            response = connection.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        finally:
            connection.close()

    def test_api_updates_with_file_and_keeps_source_errors_independent(self):
        status, body, headers = self.request('/api/snapshots')
        self.assertEqual(status, 200)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        gate, invalid, missing = json.loads(body)['sources']
        self.assertEqual(gate['data']['counts']['blocked'], 1)
        self.assertEqual(invalid['state'], 'invalid')
        self.assertEqual(missing['state'], 'missing')
        self.assertNotIn(str(self.gate.parent), body.decode())
        self.monitor.write_text('{"capture": {"mode": "offline"}, "services": []}', encoding='utf-8')
        _, updated, _ = self.request('/api/snapshots')
        self.assertEqual(json.loads(updated)['sources'][1]['state'], 'ok')

    def test_only_local_origins_can_read_configured_reports(self):
        status, page, headers = self.request('/')
        self.assertEqual(status, 200)
        self.assertIn(b'/dashboard.js', page)
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        self.assertEqual(self.request('/dashboard.js')[0], 200)
        self.assertEqual(self.request('/api/snapshots', host='external.example')[0], 403)
        self.assertEqual(self.request('/monitor.json')[0], 404)
        self.assertEqual(self.request('/api/snapshots', method='POST')[0], 501)


class WatchTests(unittest.TestCase):
    def test_watch_serves_the_capture_report_and_closes_the_session(self):
        report = {
            'capture': {'mode': 'live', 'continuous': True},
            'services': [{'port': 8080, 'packets': 5}],
            'updated_at': '2026-01-01T10:00:00+00:00',
            'observation_status': 'observed',
        }
        servers = []

        def bind_ephemeral_port(port, sources):
            self.assertEqual(port, 8765)
            server = DashboardServer(0, sources)
            servers.append(server)
            return server

        def capture(args, profiles, *, on_report):
            self.assertTrue(args.auto and args.repeat and args.egress)
            self.assertEqual(args.live, 'any')
            self.assertEqual(args.duration, 10)
            self.assertEqual(args.packet_log, 200)
            self.assertEqual(args.exclude_port, [5432])
            watch.service_monitor.atomic_json(args.json_path, report)
            connection = http.client.HTTPConnection(ADDRESS, servers[0].server_port, timeout=2)
            try:
                connection.request('GET', '/api/snapshots')
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(json.load(response)['sources'][0]['data'], report)
            finally:
                connection.close()
            on_report(report)
            return 130

        with mock.patch.object(watch.dashboard, 'DashboardServer', side_effect=bind_ephemeral_port), \
             mock.patch.object(watch.service_monitor, 'run_capture', side_effect=capture), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(watch.main(['--egress', '--exclude-port', '5432']), 130)

        self.assertIn('TCP services 1 | Packets 5', output.getvalue())
        self.assertFalse(servers[0].sources[0][1].exists())
        self.assertEqual(servers[0].socket.fileno(), -1)
