"""Switch on a computer in the same LAN: the Controller names its network card, this machine sends the packet."""
import ipaddress
import json
import re
import socket

import store
import wg_tunnel

SKIPPED = re.compile(r'lo$|docker|veth|br-[0-9a-f]{12}$|virbr|Loopback', re.I)


def places(own):
    """[(address of this machine, broadcast address)] of the networks that are no tunnel."""
    found = []
    for link in json.loads(wg_tunnel.run('ip', '-j', '-4', 'address', 'show') or '[]'):
        name = link.get('ifname', '')
        if name in own or SKIPPED.match(name):
            continue
        for item in link.get('addr_info', ()):
            address = ipaddress.ip_interface('%s/%s' % (item['local'], item.get('prefixlen', 32)))
            if address.network.prefixlen <= 30 and not address.is_loopback and not address.is_link_local:
                found.append((str(address.ip), str(address.network.broadcast_address)))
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
    """Called with every verified list. Carried out once. Returns a line for the log."""
    order = export.get('wake')
    if (not isinstance(order, dict) or not re.fullmatch('[0-9a-f]{16}', str(order.get('id'))) or not re.fullmatch('([0-9a-f]{2}:){5}[0-9a-f]{2}', str(order.get('mac')))
            or (store.setting('wake') or {}).get('order') == order['id']):
        return ''
    store.put('wake', {'order': order['id'], 'problem': ''})  # First: never twice.
    problem = send(order['mac'], own)
    if problem:
        store.put('wake', {'order': order['id'], 'problem': problem})
        return 'LỖI: chưa bật được máy %s: %s' % (order['mac'], problem)
    return 'Đã gửi tín hiệu bật máy %s theo yêu cầu của Controller' % order['mac']


def report():
    """For the Controller: the last order and what stopped it."""
    record = store.setting('wake') or {}
    return {'order': str(record.get('order', ''))[:16], 'problem': str(record.get('problem', ''))[:300]}
