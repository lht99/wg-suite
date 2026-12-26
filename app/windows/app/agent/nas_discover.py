"""Find the VPS behind a WireGuard interface that already exists (made by WGDashboard, wg-quick...).

Read-only. Only addresses inside the tunnel are asked, and only the ones that can be the VPS.
"""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import socket
import time

from nas_interfaces import READER

PORTS = (9555, 9000)  # The current default, then the one of older Controllers.
RECENT = 180
MAX_HOSTS = 6


def networks(peer):
    result = []
    for value in peer['allowed_ips'].split(','):
        try:
            net = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError:
            continue
        if net.version == 4:
            result.append(net)
    return result


def vps_peer(peers, network, address):
    """The peer that carries traffic for the first address of the network, where the VPS normally is."""
    first = next(network.hosts())
    found = [(max(n.prefixlen for n in nets if first in n), peer) for peer in peers
             for nets in [networks(peer)] if any(first in n for n in nets)]
    if str(first) == address or not found:
        return None
    return max(found, key=lambda item: item[0])[1]


def tunnel(name, address, network, now=None):
    """State of the tunnel to the VPS, in words the user can act on."""
    peers = READER.peers(name)['peers']
    peer = vps_peer(peers, ipaddress.ip_network(network), address)
    if peer is None:
        return {'state': 'missing', 'text': '%s chưa có peer nào mang IP %s, địa chỉ VPS thường dùng.'
                % (name, next(ipaddress.ip_network(network).hosts()))}, peers
    age = int(now or time.time()) - peer['handshake'] if peer['handshake'] else None
    if age is None:
        return {'state': 'down', 'text': 'Chưa bắt tay lần nào với VPS. Kiểm tra Endpoint và key của peer.'}, peers
    if age > RECENT:
        return {'state': 'old', 'text': 'Lần bắt tay cuối với VPS đã %d phút.' % (age // 60)}, peers
    return {'state': 'ok', 'text': 'Đang thông, bắt tay %d giây trước.' % max(0, age)}, peers


def is_controller(host, port):
    """Every Controller version answers an unknown command with a JSON error."""
    try:
        with socket.create_connection((host, port), timeout=2) as connection:
            connection.settimeout(3)
            connection.sendall(b'{"cmd":"agent_probe"}\n')
            answer = json.loads(connection.makefile('rb').readline(4096))
        return isinstance(answer, dict) and answer.get('message') == 'unsupported command'
    except (OSError, ValueError):
        return False


def candidates(address, network, peers, saved=''):
    """Saved address, first address of the network, then peers that are connected now."""
    net, now = ipaddress.ip_network(network), time.time()
    hosts = [saved] if saved else []
    hosts.append(str(next(net.hosts())))
    for peer in sorted(peers, key=lambda p: -p['handshake']):
        if peer['handshake'] and now - peer['handshake'] <= RECENT:
            hosts += [str(n.network_address) for n in networks(peer) if n.prefixlen == 32 and n.network_address in net]
    return [h for h in dict.fromkeys(hosts) if h != address][:MAX_HOSTS]


def find(name, address, network, saved='', ports=PORTS):
    state, peers = tunnel(name, address, network)
    hosts = candidates(address, network, peers, saved)
    targets = [(host, port) for port in ports for host in hosts]
    with ThreadPoolExecutor(2 * MAX_HOSTS) as pool:
        answers = list(pool.map(lambda target: is_controller(*target), targets))
    host, port = next((t for t, ok in zip(targets, answers) if ok), ('', ports[0]))
    return {'tunnel': state, 'controller': host, 'port': port}
