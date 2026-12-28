"""Switch on a computer in the same LAN: the Controller names its network card, this machine sends the packet."""
import ipaddress
import json
import re
import socket
import time

import store
import wg_tunnel

# Not `vEthernet (...)`: with Hyper-V, which the sharing of a Windows gateway needs, that is the network card of the LAN.
SKIPPED = re.compile(r'lo$|docker|veth|br-[0-9a-f]{12}$|virbr|[Ll]oopback')
KEPT = 20


def places(own):
    """[(address of this machine, broadcast address)] of the networks that are no tunnel."""
    return [(str(a.ip), str(a.network.broadcast_address)) for a in networks(own)]


def networks(own):
    """The addresses of this machine with their networks, without tunnels and those of containers."""
    found = []
    for link in json.loads(wg_tunnel.run('ip', '-j', '-4', 'address', 'show') or '[]'):
        name = link.get('ifname', '')
        if name in own or SKIPPED.match(name):
            continue
        for item in link.get('addr_info', ()):
            address = ipaddress.ip_interface('%s/%s' % (item['local'], item.get('prefixlen', 32)))
            if address.network.prefixlen <= 30 and not address.is_loopback and not address.is_link_local:
                found.append(address)
    return found


def send(mac, own, open_socket=socket.socket):
    """Returns why it did not work, or ''."""
    packet, sent = b'\xff' * 6 + bytes.fromhex(mac.replace(':', '')) * 16, 0
    try:
        where = places(own)
    except (OSError, ValueError, KeyError, wg_tunnel.subprocess.SubprocessError) as exc:
        return 'Không đọc được mạng LAN của máy này (%s)' % type(exc).__name__
    for address, broadcast in where:
        try:
            with open_socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
                link.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                link.bind((address, 0))
                for _ in range(3):  # A datagram may be lost.
                    for port in (9, 7):
                        link.sendto(packet, (broadcast, port))
                sent += 1
        except OSError:
            pass
    return '' if sent else 'Máy này không gửi được vào mạng LAN nào'


def heard(export, own):
    """Called with every verified list. Every order is carried out once. Returns a line for the log."""
    remember(export.get('wakes'))
    orders = export.get('wake_orders')  # From version 117. Before, a second order took the place of the first.
    lines = [carry_out(order, own) for order in (orders[:KEPT] if isinstance(orders, list) else [export.get('wake')])]
    return '; '.join(line for line in lines if line)


def carry_out(order, own):
    done = store.setting('woken') or []
    if (not isinstance(order, dict) or not re.fullmatch('[0-9a-f]{16}', str(order.get('id'))) or not re.fullmatch('([0-9a-f]{2}:){5}[0-9a-f]{2}', str(order.get('mac')))
            or order['id'] in [w['order'] for w in done] + [(store.setting('wake') or {}).get('order')]):
        return ''
    last = {'order': order['id'], 'mac': order['mac'], 'at': int(time.time())}
    store.put('woken', [*done, dict(last, problem='')][-KEPT:])  # First: never twice.
    problem = send(order['mac'], own)
    if problem:
        store.put('woken', [*done, dict(last, problem=problem)][-KEPT:])
    store.put('wake', dict(last, problem=problem))
    if problem:
        return 'LỖI: chưa bật được máy %s: %s' % (order['mac'], problem)
    return 'Đã gửi tín hiệu bật máy %s theo yêu cầu của Controller' % order['mac']


def remember(machines):
    """The computers that this gateway switches on, for its page. A Controller before 117 does not say it."""
    if isinstance(machines, list) and len(machines) <= 100 and all(isinstance(m, dict) and isinstance(m.get('name'), str) and isinstance(m.get('mac'), str) for m in machines):
        kept = [{'name': m['name'][:60], 'mac': m['mac'][:17]} for m in machines]
        if kept != (store.setting('wakes') or []):
            store.put('wakes', kept)


def view():
    """[(name, mac, when it was last switched on or 0, what stopped it)]"""
    last = {w['mac']: w for w in store.setting('woken') or []}
    return [(m['name'], m['mac'], last.get(m['mac'], {}).get('at', 0), last.get(m['mac'], {}).get('problem', '')) for m in store.setting('wakes') or []]


def report():
    """For the Controller: the last order and what stopped it."""
    record = store.setting('wake') or {}
    return {'order': str(record.get('order', ''))[:16], 'problem': str(record.get('problem', ''))[:300]}


def reports():
    """The same for every order of late."""
    return [{'order': w['order'], 'problem': w['problem'][:300]} for w in store.setting('woken') or []]


LAN = {'at': 0, 'found': []}


def lan():
    """Where devices in the same LAN reach this machine, the way to the Internet first. Looked up once a minute."""
    if not LAN['at'] or time.monotonic() - LAN['at'] > 60:
        try:
            found = networks(set(wg_tunnel.interfaces()))
            ways = json.loads(wg_tunnel.run('ip', '-j', '-4', 'route', 'get', '1.1.1.1') or '[]')
            first = ways[0].get('prefsrc') if ways else ''
            LAN['found'] = [str(a) for a in sorted(found, key=lambda a: str(a.ip) != first)][:8]
        except (OSError, ValueError, KeyError, IndexError, wg_tunnel.subprocess.SubprocessError):
            pass  # The last ones stay.
        LAN['at'] = time.monotonic()
    return LAN['found']
