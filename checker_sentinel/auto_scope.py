"""Bounded, passive Linux interface and TCP listener inventory."""
from __future__ import annotations

import collections
import dataclasses
import ipaddress
import json
import os
import subprocess


MAX_SERVICES = 64
EGRESS_IDLE_SECONDS = 300
LOOPBACK = ('127.0.0.0/8', '::1/128')
# Keep common internal and special-use ranges out of the capture pipe. The
# classifier additionally checks is_global for the exact remote address.
NON_PUBLIC = (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16',
    '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16',
    '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3',
    '::/128', 'fc00::/7', 'fe80::/10', 'ff00::/8', '2001:db8::/32',
)


class ScopeError(Exception):
    pass


@dataclasses.dataclass(frozen=True, slots=True)
class Service:
    direction: str
    port: int
    address: str | None = None


def inventory(*command):
    try:
        return subprocess.run(command, capture_output=True, text=True, check=True,
                              timeout=5, env={**os.environ, 'LC_ALL': 'C'}).stdout
    except FileNotFoundError as exc:
        raise ScopeError(f'--auto requires iproute2 ({command[0]} was not found)') from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScopeError(f'could not read local TCP discovery inventory using {command[0]}') from exc


def interface_addresses(interface):
    try:
        interfaces = json.loads(inventory('ip', '-j', 'address', 'show'))
        if interface != 'any' and not any(item['ifname'] == interface for item in interfaces):
            raise ScopeError(f'capture interface {interface!r} was not found')
        addresses = collections.defaultdict(set)
        for item in interfaces:
            for entry in item.get('addr_info', ()):
                if entry.get('family') not in ('inet', 'inet6'):
                    continue
                address = ipaddress.ip_address(entry['local'])
                if not (address.is_loopback or address.is_multicast or address.is_unspecified):
                    addresses[address].add(item['ifname'])
        return addresses
    except (KeyError, TypeError, ValueError) as exc:
        raise ScopeError('invalid address inventory from iproute2') from exc


def listening_endpoints(addresses):
    endpoints = set()
    for family in (4, 6):
        rows = inventory('ss', f'-{family}', '-HlnteO')
        for line in rows.splitlines():
            cols = line.split()
            if len(cols) < 5 or cols[0] != 'LISTEN':
                continue
            host, _, raw_port = cols[3].rpartition(':')
            host, _, device = host.strip('[]').partition('%')
            try:
                port = int(raw_port)
                bound = ipaddress.ip_address(host) if host != '*' else None
            except ValueError:
                continue
            if not 1 <= port <= 65535:
                continue
            if isinstance(bound, ipaddress.IPv6Address) and bound.ipv4_mapped is not None:
                bound = bound.ipv4_mapped
            if bound is None or bound.is_unspecified:
                families = (4, 6) if family == 6 and 'v6only:0' in cols else (family,)
                endpoints.update((a, port) for a, ifaces in addresses.items()
                                 if a.version in families and (not device or device in ifaces))
            elif bound in addresses and (not device or device in addresses[bound]):
                endpoints.add((bound, port))
    return endpoints


def _ordered(addresses):
    return sorted(addresses, key=lambda a: (a.version, int(a)))


def _any(clauses):
    return '(' + ' or '.join(clauses) + ')'


class AutoScope:
    def __init__(self, interface, addresses, local_addresses, endpoints, *,
                 excluded_nets=(), excluded_ports=(), egress=False, flow_limit=10000):
        self.interface = interface
        self.selected_port = None
        self.addresses = {address.packed for address in addresses}
        self.local = {address.packed for address in local_addresses}
        self.excluded_nets = tuple(excluded_nets)
        self.excluded_ports = frozenset(excluded_ports)
        self.egress = egress
        self.flow_limit = flow_limit
        self.flows = collections.OrderedDict()
        self.egress_services = {}
        self.egress_evicted = 0
        self.listeners = {(a.packed, port): Service('inbound', port, str(a))
                          for a, port in sorted(endpoints, key=lambda e: (e[1], e[0].version, int(e[0])))}
        self.capture_filter = self._filter(addresses, local_addresses, endpoints)

    def _filter(self, addresses, local_addresses, endpoints):
        if not addresses:
            return None
        local_src = _any(f'src host {a}' for a in _ordered(addresses))
        local_dst = _any(f'dst host {a}' for a in _ordered(addresses))
        by_address = collections.defaultdict(set)
        for addr, port in endpoints:
            by_address[addr].add(port)
        clauses = []
        for direction in ('src', 'dst'):
            for addr in _ordered(by_address):
                ports = _any(f'{direction} port {port}' for port in sorted(by_address[addr]))
                clauses.append(f'({direction} host {addr} and {ports})')
        if self.egress:
            for local, peer in ((local_src, 'dst'), (local_dst, 'src')):
                internal = _any(f'{peer} net {net}' for net in NON_PUBLIC)
                clauses.append(f'({local} and not {internal})')
        if not clauses:
            return None
        known_src = _any(f'src host {a}' for a in _ordered(local_addresses))
        known_dst = _any(f'dst host {a}' for a in _ordered(local_addresses))
        excluded = [f'net {net}' for net in (*LOOPBACK, *self.excluded_nets)]
        excluded.extend(f'port {port}' for port in sorted(self.excluded_ports))
        return (f'tcp and {_any(clauses)} and not ({known_src} and {known_dst}) '
                f'and not {_any(excluded)}')

    def metadata(self):
        return {
            'mode': 'auto', 'interface': self.interface,
            'selected_port': self.selected_port,
            'local_addresses': [str(a) for a in _ordered(ipaddress.ip_address(p) for p in self.addresses)],
            'listener_count': len(self.listeners), 'egress': self.egress,
            'excluded_networks': [str(net) for net in self.excluded_nets],
            'excluded_ports': sorted(self.excluded_ports),
            'egress_flows_evicted': self.egress_evicted,
        }

    def retain_egress_flows(self, previous, now):
        if not (self.egress and previous is not None):
            return
        for flow, last in previous.flows.items():
            local, _, peer, port = flow
            if now - last >= EGRESS_IDLE_SECONDS or local not in self.addresses or peer in self.local:
                continue
            self.flows[flow] = last
            self.egress_services[port] = previous.egress_services[port]

    def classify(self, packet, now):
        src_local, dst_local = packet.src in self.addresses, packet.dst in self.addresses
        if src_local == dst_local or (packet.src in self.local and packet.dst in self.local):
            return None, 'outside_capture_scope'
        if packet.sport in self.excluded_ports or packet.dport in self.excluded_ports:
            return None, 'excluded_port'
        incoming = dst_local
        local, peer, local_port, peer_port = ((packet.dst, packet.src, packet.dport, packet.sport)
                                             if incoming else (packet.src, packet.dst, packet.sport, packet.dport))
        remote = ipaddress.ip_address(peer)
        if remote.is_loopback or any(remote in net or ipaddress.ip_address(local) in net
                                     for net in self.excluded_nets):
            return None, 'excluded_network'
        while self.flows:
            first, last = next(iter(self.flows.items()))
            if now - last < EGRESS_IDLE_SECONDS:
                break
            del self.flows[first]
        syn = bool(packet.flags & 0x02) and not bool(packet.flags & 0x10)
        flow = local, local_port, peer, peer_port
        listener = self.listeners.get((local, local_port))
        if self.selected_port and listener is None and peer_port != self.selected_port:
            return None, 'outside_capture_scope'
        if incoming and syn:
            if listener is not None:
                self.flows.pop(flow, None)
                return (listener, incoming, incoming), None
            return None, 'outside_capture_scope'
        if listener is not None and flow not in self.flows and not syn:
            return (listener, incoming, incoming), None
        if not self.egress or not remote.is_global or remote.is_multicast:
            return None, 'outside_capture_scope'
        if flow not in self.flows:
            if incoming or not syn:
                return None, 'unobserved_egress_flow'
            if peer_port not in self.egress_services:
                if len(self.egress_services) >= MAX_SERVICES:
                    return None, 'egress_service_limit'
                self.egress_services[peer_port] = Service('outbound', peer_port)
            if len(self.flows) >= self.flow_limit:
                self.flows.popitem(last=False)
                self.egress_evicted += 1
        if packet.flags & 0x04:
            self.flows.pop(flow, None)
        else:
            self.flows[flow] = now
            self.flows.move_to_end(flow)
        return (self.egress_services[peer_port], incoming, not incoming), None


def discover(interface, local_ips, excluded_nets, excluded_ports, egress, flow_limit):
    all_addresses = interface_addresses(interface)
    addresses = {address: ifaces for address, ifaces in all_addresses.items()
                 if interface == 'any' or interface in ifaces}
    if local_ips and set(local_ips) - addresses.keys():
        raise ScopeError('--local-ip must be a non-loopback address on the capture interface')
    addresses = {address: ifaces for address, ifaces in addresses.items()
                 if not any(address in net for net in excluded_nets)
                 and (not local_ips or address in local_ips)}
    if len(all_addresses) > MAX_SERVICES:
        raise ScopeError('too many local addresses for bounded automatic capture; use an explicit service port')
    endpoints = {(a, port) for a, port in listening_endpoints(addresses) if port not in excluded_ports}
    if len(endpoints) > MAX_SERVICES:
        raise ScopeError('too many TCP listener endpoints; narrow capture with --local-ip or --exclude-port')
    return AutoScope(interface, addresses, all_addresses, endpoints, excluded_nets=excluded_nets,
                     excluded_ports=excluded_ports, egress=egress, flow_limit=flow_limit)
