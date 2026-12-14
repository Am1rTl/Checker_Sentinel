import ipaddress
import json
from types import SimpleNamespace
import unittest
from unittest import mock

from checker_sentinel.auto_scope import AutoScope
from checker_sentinel.controls import WatchControls
from checker_sentinel.service_monitor import Monitor
from test_monitor import frame


class ControlsTests(unittest.TestCase):
    def setUp(self):
        self.local = ipaddress.ip_address('192.0.2.10')
        scope = AutoScope('eth0', [self.local], [self.local], [(self.local, 8080), (self.local, 22)])
        self.monitor = Monitor([], scope=scope, packet_log_limit=4)
        args = SimpleNamespace(allow_block_port=[8080], live='any', focus_port=None,
                               duration=10, exclude_port=[5432])
        self.controls = WatchControls(args, b'private-test-key')
        self.controls.blocks.update = mock.Mock()

    def test_isolated_service_threshold_and_action(self):
        for i in range(30):
            for port in (8080, 22):
                self.monitor.feed(i / 10, 1, frame('192.0.2.5', str(self.local), 40000+i, port))
        report = self.monitor.report({'mode': 'live'})
        log = report['packet_log']
        self.assertEqual(len(log['items']), 4)
        self.assertEqual(log['flagged_packets'], 2)
        self.assertEqual(log['items'][0]['signal'], 'syn_burst')
        self.controls.publish(report)
        state = self.controls.state()
        self.assertNotIn('private-test-key', json.dumps(state))
        self.assertEqual(len(state['candidates']), 1)
        ident, item = next(iter(state['candidates'].items()))
        self.assertEqual((item['count'], item['port']), (30, 8080))
        action = {'action': 'block', 'id': ident, 'source': '203.0.113.1'}
        with self.assertRaises(ValueError):
            self.controls.change(action)
        self.controls.blocks.update.assert_not_called()
        action['key'] = 'private-test-key'
        with mock.patch('checker_sentinel.controls.interface_addresses', return_value={self.local}):
            self.controls.change(action)
            with self.assertRaises(ValueError):
                self.controls.change(action)
        target = self.controls.blocks.update.call_args.args[0]
        self.assertEqual(target.source, '192.0.2.5')
        self.assertEqual(target.port, 8080)
        self.controls.change(dict(action, action='unblock'))
        self.controls.blocks.update.assert_called_with(target, remove=True)
        self.assertEqual(self.controls.state()['active'], [])

    def test_selection_validation(self):
        request = dict(action='select', interface='any', port=8080)
        self.controls.change(request)
        self.assertEqual(self.controls.selection(), ('any', 8080))
        for port in (-1, 0, '22', 5432, 65536):
            with self.assertRaises(ValueError):
                self.controls.change(dict(request, port=port))

    def test_threshold_history_remains_visible_after_an_empty_window(self):
        for i in range(30):
            self.monitor.feed(i / 10, 1, frame('192.0.2.5', str(self.local), 40000+i, 8080))
        report = self.monitor.report({'mode': 'live'})
        self.controls.publish(report)
        idle = self.monitor.report({'mode': 'live'})
        idle['packet_log']['indicators'] = []
        self.controls.publish(idle)

        state = self.controls.state()
        self.assertEqual(state['candidates'], {})
        self.assertEqual(len(state['recent_thresholds']), 1)
        window, = state['recent_thresholds']
        self.assertEqual(window['interface'], 'eth0')
        self.assertEqual(window['indicators'], report['packet_log']['indicators'])

        for _ in range(11):
            self.controls.publish(idle)
        self.assertEqual(self.controls.state()['recent_thresholds'], [])

    def test_single_reset_is_diagnostic(self):
        self.monitor.feed(1, 1, frame('192.0.2.5', str(self.local), 44000, 8080, flags=4))
        report = self.monitor.report({'mode': 'live'})
        self.controls.publish(report)
        self.assertEqual(report['packet_log']['items'][0]['score'], 1)
        self.assertEqual(self.controls.state()['candidates'], {})
