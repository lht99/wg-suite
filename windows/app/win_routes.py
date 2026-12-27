"""One route per device, for a tunnel whose own address is a single /32.

Windows makes a route for the network of an address, such as 10.9.9.3/24. A tunnel made with
100.100.100.3/32 has none, so each device needs its own; the earlier Windows agent did the same.
Only the routes added here are removed. networks() does the same for a network behind a device.
"""
import ctypes
from ctypes import wintypes
import ipaddress
import socket
import sqlite3
import struct
import subprocess

import win_adapters

ADDED = {}  # interface -> addresses whose route was made here


class Row(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in ('destination', 'mask', 'policy', 'next_hop', 'interface', 'type', 'protocol', 'age', 'next_as',
                                              'metric1', 'metric2', 'metric3', 'metric4', 'metric5')]


def rows():
    """The IPv4 route table of Windows."""
    size, call = wintypes.ULONG(65536), ctypes.WinDLL('iphlpapi').GetIpForwardTable
    for _ in range(4):
        buffer = ctypes.create_string_buffer(size.value)
        code = call(buffer, ctypes.byref(size), 0)
        if code != 122:  # ERROR_INSUFFICIENT_BUFFER
            break
    if code:
        raise OSError(code, 'GetIpForwardTable')
    count = wintypes.DWORD.from_buffer(buffer).value
    return list((Row * count).from_buffer(buffer, ctypes.sizeof(wintypes.DWORD)))


def table(index):
    """Networks that have a route through this adapter."""
    text = lambda row, place: socket.inet_ntoa(ctypes.string_at(ctypes.addressof(row) + place, 4))
    return {str(ipaddress.ip_network(text(row, 0) + '/' + text(row, 4), strict=False)) for row in rows() if row.interface == index}


def beside(name):
    """{'connect': function} that reaches the Internet without this tunnel, also while its peers are dead. Needed to learn
    that the device was locked or that the VPS moved, when all traffic goes into the tunnel."""
    tunnel = win_adapters.indexes().get(name)
    others = [r for r in rows() if r.destination == 0 and r.mask == 0 and r.interface != tunnel]
    if tunnel is None or not others:
        return {}
    index = min(others, key=lambda r: r.metric1).interface

    def connect(address, timeout):
        link = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            link.settimeout(timeout)
            link.setsockopt(socket.IPPROTO_IP, 31, struct.pack('!I', index))  # IP_UNICAST_IF
            link.connect((socket.gethostbyname(address[0]), address[1]))
        except BaseException:
            link.close()
            raise
        return link
    return {'connect': connect}


def hosts(index):
    """Addresses that have their own route through this adapter."""
    return {net[:-3] for net in table(index) if net.endswith('/32')}


def netsh(action, address, index, length=32):
    shown = subprocess.run(['netsh', 'interface', 'ipv4', action, 'route', 'prefix=%s/%d' % (address, length), 'interface=%d' % index, 'nexthop=0.0.0.0', 'store=active'],
                           capture_output=True, text=True, errors='replace', timeout=15)
    return shown.returncode == 0


def ensure(name, network):
    """(added, failed) numbers of routes."""
    items = win_adapters.addresses().get(name, [])
    local = [ipaddress.ip_interface('%s/%d' % item) for item in items]
    if not local or any(network.subnet_of(i.network) for i in local):
        return 0, 0  # Windows already sends the whole network here.
    shown = subprocess.run(['wg', 'show', name, 'allowed-ips'], capture_output=True, text=True, timeout=10, check=True).stdout
    wanted = set()
    for line in shown.splitlines():
        for value in line.partition('\t')[2].replace(',', ' ').split():
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError:
                continue
            if net.version == 4 and net.prefixlen == 32 and net.subnet_of(network) and not any(net.network_address in i.network for i in local):
                wanted.add(str(net.network_address))
    index = win_adapters.indexes()[name]
    present, mine = hosts(index), ADDED.setdefault(name, set())
    failed = 0
    for address in sorted(wanted - present):
        if netsh('add', address, index):
            mine.add(address)
        else:
            failed += 1
    for address in sorted(mine - wanted):
        if address not in present or netsh('delete', address, index):
            mine.discard(address)
    return len(wanted - present) - failed, failed


NETWORKS = {}  # interface -> networks whose route was made here


def remembered(made=None):
    """Kept with the settings of the interface: a route outlives this program, and must still be removed after a restart."""
    try:
        import store
        if made is None:
            return set(store.setting('routes_made') or [])
        store.put('routes_made', sorted(made))
    except (ImportError, OSError, ValueError, sqlite3.Error):
        pass
    return set()


def networks(name, wanted):
    """Used in place of nas_routes.apply: (added, removed, failed)."""
    if name not in NETWORKS:
        NETWORKS[name] = remembered()
    index, mine = win_adapters.indexes()[name], NETWORKS[name]
    before = set(mine)
    if not wanted and not mine:
        return [], [], []
    present, added, removed, failed = table(index), [], [], []
    for net in sorted(wanted - present):
        address, _, length = net.partition('/')
        if netsh('add', address, index, int(length)):
            mine.add(net)
            added.append(net)
        else:
            failed.append(net)
    for net in sorted(mine - wanted):
        address, _, length = net.partition('/')
        if net not in present or netsh('delete', address, index, int(length)):
            mine.discard(net)
            removed.append(net)
        else:
            failed.append(net)
    if mine != before:
        remembered(mine)
    return added, removed, failed
