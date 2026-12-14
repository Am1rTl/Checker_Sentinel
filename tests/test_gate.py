import asyncio
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from checker_sentinel.gate import RECENT_EVENT_LIMIT, Gate, Detector
from checker_sentinel.gate_status import summary


class Learning(unittest.TestCase):
    def test_rounds(self):
        d = Detector(0, 60, 5)
        for t in (0, 60, 120, 299, 300):
            d.record('regular', t)
        for t in range(60):
            d.record('burst', t)
        self.assertEqual(d.candidates(), {'regular'})

    def test_round_threshold_rounds_up(self):
        d = Detector(0, 60, 6)
        for i in range(5):
            d.record('five', 60 * i)
            if i < 4:
                d.record('four', 60 * i)
        self.assertEqual(d.required_rounds, 5)
        self.assertEqual(d.candidates(), {'five'})

    def test_fallback(self):
        g = Gate(SimpleNamespace(period=1, rounds=5, checker=[], mode='enforce'))
        g.freeze()
        self.assertEqual(g.mode, 'observe')
        g.detector.limit = 1
        for i in range(5):
            g.detector.record('first', g.detector.start + i)
        g.detector.record('extra', g.detector.start)
        g.freeze()
        self.assertEqual(g.mode, 'observe')


class LocalTCP(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.hits = 0

        async def echo(r, w):
            self.hits += 1
            w.write(await r.read())
            await w.drain()
            w.close()

        async def listen(handler):
            server = await asyncio.start_server(handler, '127.0.0.1', 0)
            self.addAsyncCleanup(server.wait_closed)
            self.addCleanup(server.close)
            return server.sockets[0].getsockname()[1]

        args = SimpleNamespace(period=60, rounds=5, checker=[], mode='enforce',
                               listen='127.0.0.1', backend='127.0.0.1', target=await listen(echo),
                               capacity=10, idle=5)
        self.g = Gate(args)
        self.port = await listen(self.g.handle)
        args.port = self.port

    async def query(self):
        r,w = await asyncio.open_connection('127.0.0.1', self.port)
        try:
            w.write(b'hello')
            w.write_eof()
            return await asyncio.wait_for(r.read(), 2)
        except ConnectionError:
            return b''
        finally:
            w.close()

    async def test_learn_and_filter(self):
        for i in range(5):
            self.g.detector.start -= 60 if i else 0
            self.assertEqual(await self.query(), b'hello')
        self.g.freeze()
        self.assertEqual(self.g.mode, 'enforce')
        self.assertEqual(await self.query(), b'hello')
        self.g.allowed = {'192.0.2.1'}
        self.assertEqual(await self.query(), b'')
        self.assertEqual(self.hits, 6)
        self.assertEqual(self.g.stats['blocked'], 1)

    async def test_shadow(self):
        self.g.mode = 'shadow'
        self.assertEqual(await self.query(), b'hello')
        self.assertEqual(self.g.stats['would_block'], 1)
        self.assertEqual(self.hits, 1)

    async def test_snapshot_counts_relay_and_policy_decisions(self):
        self.g.mode = 'shadow'
        self.assertEqual(await self.query(), b'hello')
        self.g.mode = 'enforce'
        self.assertEqual(await self.query(), b'')

        snapshot = self.g.snapshot()
        self.assertEqual(snapshot['counts']['accepted'], 2)
        self.assertEqual(snapshot['counts']['forwarded'], 1)
        self.assertEqual(snapshot['counts']['would_block'], 1)
        self.assertEqual(snapshot['counts']['blocked'], 1)
        self.assertEqual(snapshot['bytes'], {'client_to_backend': 5, 'backend_to_client': 5})
        events = snapshot['events']
        self.assertEqual([event['action'] for event in events], ['blocked', 'would_block'])
        for event in events:
            self.assertEqual(event['reason'], 'source_not_allowlisted')
            self.assertEqual(event['client']['address'], '127.0.0.1')
            self.assertGreater(event['client']['port'], 0)
            self.assertEqual(datetime.fromisoformat(event['timestamp']).tzinfo, timezone.utc)
        report = summary(snapshot)
        self.assertIn('Allowlist threshold 4/5 rounds', report)
        self.assertIn('Recent TCP connection events', report)
        self.assertIn(f"blocked | 127.0.0.1:{events[0]['client']['port']} | source_not_allowlisted", report)

    async def test_event_history_keeps_only_recent_events_for_this_listener(self):
        other = Gate(self.g.args)
        for port in range(1024, 1024 + RECENT_EVENT_LIMIT + 1):
            self.g.record_event('blocked', 'source_not_allowlisted', ('127.0.0.1', port))
        events = self.g.snapshot()['events']
        self.assertEqual(len(events), RECENT_EVENT_LIMIT)
        self.assertEqual(events[0]['client']['port'], 1024 + RECENT_EVENT_LIMIT)
        self.assertEqual(events[-1]['client']['port'], 1025)
        self.assertEqual(other.snapshot()['events'], [])

    async def test_disconnect_on_freeze(self):
        r,w = await asyncio.open_connection('127.0.0.1', self.port)
        try:
            for i in range(5):
                self.g.detector.record('192.0.2.1', self.g.detector.start + i*60)
            while not self.g.active:
                await asyncio.sleep(0)
            self.g.freeze()
            self.assertEqual(await asyncio.wait_for(r.read(), 2), b'')
            self.assertEqual(self.g.stats['disconnected'], 1)
            event, = self.g.snapshot()['events']
            self.assertEqual(event['action'], 'disconnected')
            self.assertEqual(event['reason'], 'source_not_allowlisted_after_learning')
            self.assertEqual(event['client']['port'], w.get_extra_info('sockname')[1])
        finally:
            w.close()
