"""Local controls for a live watch session. Only server-observed peers are eligible."""
import ipaddress
import math
import secrets
import socket
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass

from .auto_scope import interface_addresses


@dataclass(frozen=True)
class Target:
    source: str
    destination: str
    port: int


class TemporaryBlocks:
    def __init__(self):
        self.table = 'sentinel_' + secrets.token_hex(6)
        self.created = False
        self.active = {}

    def execute(self, commands):
        subprocess.run(['nft', '-f', '-'], input=commands, text=True, capture_output=True,
                       check=True, timeout=4)

    def update(self, target, remove=False):
        source = ipaddress.ip_address(target.source)
        destination = ipaddress.ip_address(target.destination)
        if source.version != destination.version or source.is_multicast or source.is_unspecified:
            raise ValueError('Некорректный адрес источника')
        if type(target.port) is not int or not 1 <= target.port <= 65535 or target.port == 22:
            raise ValueError('Защищённый порт')
        table = f'inet {self.table}'
        commands = []
        if not self.created:
            commands.extend([
                f'create table {table}',
                f'add chain {table} ingress {{ type filter hook prerouting priority -150; policy accept; }}',
            ])
            for version, family in ((4, 'ip'), (6, 'ip6')):
                commands.extend([
                    f'add set {table} peers{version} {{ type ipv{version}_addr . ipv{version}_addr . inet_service; flags timeout; }}',
                    f'add rule {table} ingress ct state new tcp flags & (syn | ack) == syn '
                    f'{family} saddr . {family} daddr . tcp dport @peers{version} counter drop',
                ])
        operation = 'delete' if remove else 'add'
        timeout = '' if remove else ' timeout 60s'
        commands.append(f'{operation} element {table} peers{source.version} '
                        f'{{ {source} . {destination} . {target.port}{timeout} }}')
        self.execute('\n'.join(commands) + '\n')
        self.created = True

    def close(self):
        if self.created:
            self.execute(f'delete table inet {self.table}\n')
            self.created = False


class WatchControls:
    def __init__(self, args, key=None):
        self.lock = threading.Lock()
        self.key = key
        self.allowed = set(args.allow_block_port)
        self.interface = args.live
        self.port = args.focus_port
        self.duration = args.duration
        self.excluded = set(args.exclude_port)
        self.window = None
        self.candidates = {}
        self.pending = {}
        self.recent_thresholds = deque(maxlen=12)
        self.blocks = TemporaryBlocks()

    def interfaces(self):
        return ['any'] + sorted(name for _, name in socket.if_nameindex()
                                if name != 'lo' and not name.startswith('-'))

    def selection(self):
        with self.lock:
            return self.interface, self.port

    def publish(self, report):
        with self.lock:
            self.window = time.monotonic()
            self.candidates.clear()
            self.pending = {key: pair for key, pair in self.pending.items()
                            if pair[0] > self.window}
            scope = report['capture'].get('scope', {})
            exceeded = [item for item in report.get('packet_log', {}).get('indicators', []) if item['eligible']]
            self.recent_thresholds.appendleft({
                'updated_at': report['updated_at'],
                'interface': scope.get('interface'),
                'port': scope.get('selected_port'),
                'indicators': exceeded,
            })
            for item in exceeded:
                if item['port'] in self.allowed:
                    ident = secrets.token_hex(12)
                    self.candidates[ident] = item
                    self.pending[ident] = (self.window + 60, item)

    def state(self):
        with self.lock:
            now = time.monotonic()
            for key, entry in list(self.blocks.active.items()):
                if entry['until'] <= now:
                    del self.blocks.active[key]
            current = self.window is not None and now - self.window < min(60, self.duration + 5)
            return dict(interfaces=self.interfaces(), interface=self.interface, port=self.port,
                        allow_ports=sorted(self.allowed),
                        candidates=self.candidates.copy() if current else {},
                        recent_thresholds=[entry for entry in self.recent_thresholds if entry['indicators']],
                        active=[dict(id=key, remaining=math.ceil(entry['until'] - now), **entry['item'])
                                for key, entry in self.blocks.active.items()])

    def change(self, request):
        action = request.get('action')
        with self.lock:
            if action == 'select':
                interface, port = request.get('interface'), request.get('port')
                if interface not in self.interfaces():
                    raise ValueError('Интерфейс недоступен')
                if port is not None and (type(port) is not int or not 1 <= port <= 65535 or port in self.excluded):
                    raise ValueError('Порт недоступен')
                self.interface, self.port = interface, port
                return
            key = request.get('key')
            if not self.key or not isinstance(key, str) or not secrets.compare_digest(key.encode(), self.key):
                raise ValueError('Нужен ключ управления из файла на сервере')
            ident = request.get('id')
            if not isinstance(ident, str):
                raise ValueError('Выберите событие')
            if action == 'unblock' and ident in self.blocks.active:
                entry = self.blocks.active[ident]
                if entry['until'] > time.monotonic():
                    self.blocks.update(entry['target'], remove=True)
                del self.blocks.active[ident]
                return
            if (action != 'block' or ident not in self.pending
                    or time.monotonic() >= self.pending[ident][0]):
                raise ValueError('Окно обновилось. Проверьте признаки ещё раз.')
            _, item = self.pending[ident]
            target = Target(item['source'], item['destination'], item['port'])
            if target.port not in self.allowed or target.port == 22:
                raise ValueError('Порт вне разрешённого списка')
            local = interface_addresses('any')
            if ipaddress.ip_address(target.destination) not in local or ipaddress.ip_address(target.source) in local:
                raise ValueError('Адреса интерфейсов изменились')
            if any(row['target'] == target for row in self.blocks.active.values()):
                raise ValueError('Ограничение уже установлено')
            self.blocks.update(target)
            self.blocks.active[ident] = dict(target=target, until=time.monotonic() + 60, item=item)
            del self.pending[ident]
            self.candidates.pop(ident, None)
