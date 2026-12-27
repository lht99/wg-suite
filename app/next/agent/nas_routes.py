"""Routes for the networks behind a peer, such as 192.168.50.0/24 behind another office.

`wg set ... allowed-ips` only tells WireGuard which peer a network belongs to. Without a route in the
system this machine sends packets for it to its default gateway. wg-quick makes routes only when an
interface starts, so a network that the Controller adds later needs one from here.

Routes made here carry their own protocol number: they are found again after a restart, and a route
of another program is never removed.
"""
import ipaddress
import json
import subprocess
import time

import wg_tunnel

MARK = '187'
_SAID, _SEEN = {}, {}


def run(*command):
    return subprocess.run(command, capture_output=True, text=True, timeout=10, check=True).stdout


def address(endpoint):
    try:
        return ipaddress.ip_address(str(endpoint or '').rpartition(':')[0].strip('[]'))
    except ValueError:
        return None


def choose(name, desired, current, managed, used):
    """({network}, {network: why it gets no route}) for what the Controller gave and WireGuard now has."""
    good, bad = set(), {}
    outside = {a for a in (address(p.get('endpoint')) for p in current.values()) if a}
    for key, peer in desired.items():
        have = {n.strip() for n in current.get(key, {}).get('allowed_ips', '').split(',')}
        for value in peer['allowed_ips'].split(','):
            net = ipaddress.ip_network(value)
            if value not in have or net.subnet_of(managed):
                continue  # The interface already covers the VPN network.
            local = next((other for other, theirs in used if other != name and theirs.overlaps(net)), None)
            if net.prefixlen < 8:
                bad[value] = 'dải quá rộng, sẽ kéo cả Internet của máy này vào tunnel'
            elif ipaddress.ip_address('1.1.1.1') in net:
                bad[value] = 'máy này dùng 1.1.1.1 để nhận ra đường Internet của nó'
            elif net.overlaps(managed):
                bad[value] = 'dải trùm lên mạng VPN'
            elif local:
                bad[value] = 'trùng với mạng của %s trên máy này' % local
            elif any(a in net for a in outside):
                bad[value] = 'dải chứa địa chỉ công khai của một máy trong VPN'
            else:
                good.add(value)
    return good, bad


def apply(name, wanted):
    """Make the routes of this program equal to `wanted`. Returns (added, removed, failed)."""
    present, ours = set(), set()
    for route in json.loads(run('ip', '-j', '-4', 'route', 'show', 'dev', name) or '[]'):
        if route.get('dst') and route['dst'] != 'default':
            net = str(ipaddress.ip_network(route['dst'], strict=False))
            present.add(net)
            if str(route.get('protocol')) == MARK:
                ours.add(net)
    added, removed, failed = [], [], []
    for action, networks, done in (('add', wanted - present, added), ('del', ours - wanted, removed)):
        for net in sorted(networks):
            try:
                run('ip', '-4', 'route', action, net, 'dev', name, 'proto', MARK)
                done.append(net)
            except (OSError, subprocess.SubprocessError):
                failed.append(net)
    return added, removed, failed


def refusals(name):
    """{network: why it has no route}"""
    return _SAID.get(name, {})


def problems(name, desired):
    """{VPN address: words} for the networks without a route."""
    bad = _SAID.get(name, {})
    return {p['wg_ip']: '; '.join('dải %s: %s' % (n, bad[n]) for n in p['allowed_ips'].split(',') if n in bad)
            for p in (desired or {}).values() if any(n in bad for n in p['allowed_ips'].split(','))}


def tick(name, desired, current, managed, record, clock=time.monotonic):
    """After a synchronization. Says each thing once, and never stops the synchronization."""
    if desired is None:
        return
    extra = sorted((key, p['allowed_ips'], current.get(key, {}).get('allowed_ips')) for key, p in desired.items()
                   if any(not ipaddress.ip_network(n).subnet_of(managed) for n in p['allowed_ips'].split(',')))
    before, moment = _SEEN.get(name, (None, 0))
    if extra == before and (not extra or clock() - moment < 30):
        return  # Looked at again now and then: an interface that was made again has lost its routes.
    _SEEN[name] = extra, clock()
    try:
        good, bad = choose(name, desired, current, managed, wg_tunnel.networks_in_use())
        added, removed, failed = apply(name, good)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        added, removed, failed, bad = [], [], [], {'': 'không đọc được bảng route (%s)' % type(exc).__name__}
    for words, networks in (('Đã thêm route tới', added), ('Đã gỡ route tới', removed)):
        if networks:
            record('%s %s qua %s' % (words, ', '.join(networks), name))
    bad.update({net: 'hệ điều hành từ chối, có thể đã có route khác tới dải này' for net in failed})
    if bad != _SAID.get(name, {}):
        _SAID[name] = bad
        for net, why in bad.items():
            record('Không tạo route%s: %s' % (' tới ' + net if net else '', why))
