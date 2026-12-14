"""Per-listener TCP admission based on local connection history."""
import argparse
import asyncio
import ipaddress
import json
import time
from collections import Counter
from contextlib import suppress
from .service_monitor import bounded


class Detector:
    def __init__(self, start, period, rounds, limit=4096):
        self.start, self.period, self.rounds = start, period, rounds
        self.limit = limit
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
                if mask.bit_count() * 5 >= self.rounds * 4}


class Gate:
    def __init__(self, args):
        self.args = args
        self.detector = Detector(time.monotonic(), args.period, args.rounds)
        self.allowed = set(args.checker)
        self.mode = args.mode if self.allowed else 'learn'
        self.stats = Counter()
        self.active = 0
        self.clients = {}

    def freeze(self):
        found = self.detector.candidates()
        if not self.detector.overflow and found:
            self.allowed = found
            self.mode = self.args.mode
            if self.mode == 'enforce':
                for task, addr in list(self.clients.items()):
                    if addr not in self.allowed:
                        task.cancel()
                        self.stats['disconnected'] += 1
        else:
            self.mode = 'observe'
        self.report()

    def report(self):
        print(json.dumps(dict(mode=self.mode, active=self.active, counts=self.stats,
                              allowed=sorted(self.allowed),
                              overflow=self.detector.overflow,
                              rounds_seen={k: v.bit_count() for k,v in self.detector.bins.items()
                                           if k in self.allowed})), flush=True)

    async def handle(self, reader, writer):
        addr = writer.get_extra_info('peername')[0]
        if self.mode in ('shadow', 'enforce') and addr not in self.allowed:
            if self.mode == 'enforce':
                self.stats['blocked'] += 1
                writer.close()
                return
            self.stats['would_block'] += 1
        if self.active >= self.args.capacity:
            self.stats['overload'] += 1
            writer.close()
            return
        self.active += 1
        self.clients[asyncio.current_task()] = addr
        upstream = None
        tasks = []
        seen = set()
        last = time.monotonic()

        async def pump(src, dst, direction):
            nonlocal last
            while True:
                data = await src.read(65536)
                if not data:
                    dst.write_eof()
                    return
                dst.write(data)
                await dst.drain()
                last = time.monotonic()
                if self.mode == 'learn' and direction not in seen:
                    seen.add(direction)
                    if len(seen) == 2:
                        self.detector.record(addr, last)

        try:
            remote, upstream = await asyncio.wait_for(
                asyncio.open_connection(self.args.backend, self.args.target), 5)
            self.stats['forwarded'] += 1
            tasks = [asyncio.create_task(pump(reader, upstream, 0)),
                     asyncio.create_task(pump(remote, writer, 1))]
            pending = set(tasks)
            while pending:
                remaining = self.args.idle - (time.monotonic() - last)
                if remaining <= 0:
                    self.stats['idle'] += 1
                    break
                done, pending = await asyncio.wait(pending, timeout=remaining,
                                                   return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
        except (OSError, asyncio.TimeoutError):
            self.stats['errors'] += 1
        finally:
            self.active -= 1
            self.clients.pop(asyncio.current_task(), None)
            for task in tasks:
                task.cancel()
            writer.close()
            if upstream:
                upstream.close()
            await asyncio.gather(*tasks, return_exceptions=True)


async def serve(args):
    gate = Gate(args)
    server = await asyncio.start_server(gate.handle, args.listen, args.port)
    async with server:
        gate.report()
        if gate.mode == 'learn':
            asyncio.get_running_loop().call_later(args.period * args.rounds, gate.freeze)
        try:
            while True:
                await asyncio.sleep(30)
                gate.report()
        finally:
            gate.report()


def ip(s):
    return str(ipaddress.ip_address(s))


def run(argv):
    p = argparse.ArgumentParser(prog='checker-sentinel gate')
    port = bounded(1, 65535)
    p.add_argument('--listen', type=ip, default='127.0.0.1')
    p.add_argument('--port', type=port, required=True)
    p.add_argument('--backend', type=ip, default='127.0.0.1')
    p.add_argument('--target', type=port, required=True)
    p.add_argument('--checker', action='append', type=ip, default=[])
    p.add_argument('--mode', choices=['shadow', 'enforce'], default='shadow')
    p.add_argument('--period', type=bounded(1, 86400))
    p.add_argument('--rounds', type=bounded(5, 120), default=10)
    p.add_argument('--capacity', type=bounded(1, 65535), default=512)
    p.add_argument('--idle', type=bounded(1, 86400), default=120)
    args = p.parse_args(argv)
    if bool(args.checker) == bool(args.period):
        p.error('Specify either --period SECONDS or one or more --checker IP')
    if args.target == args.port or ipaddress.ip_address(args.backend).is_unspecified:
        p.error('Use a distinct backend port and a specific backend address')
    with suppress(KeyboardInterrupt):
        asyncio.run(serve(args))
