import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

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
