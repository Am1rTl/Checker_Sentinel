import asyncio
import unittest
from types import SimpleNamespace
from checker_sentinel.gate import Gate, Detector


class Learning(unittest.TestCase):
    def test_rounds(self):
        d = Detector(0, 60, 5)
        for t in (0, 60, 120, 299, 300):
            d.record('regular', t)
        for t in range(60):
            d.record('burst', t)
        self.assertEqual(d.candidates(), {'regular'})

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
                               backend='127.0.0.1', target=await listen(echo),
                               capacity=10, idle=5)
        self.g = Gate(args)
        self.port = await listen(self.g.handle)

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
        finally:
            w.close()
