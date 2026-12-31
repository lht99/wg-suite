"""WireGuard, iproute2 and iptables of one pretended computer, kept in the file WGFILE. See harness.py."""
import base64
import ipaddress
import json
import os
import re
import socket
import shutil
import subprocess
import time
from types import SimpleNamespace

FILE, REAL = os.environ['WGFILE'], subprocess.run
TOOLS = ('wg', 'ip', 'wg-quick', 'nft', 'iptables', 'iptables-legacy', 'iptables-nft')


def probe_tools():
    """Keep diagnostic commands inside the simulation."""
    original = shutil.which
    shutil.which = lambda name, *args, **kwargs: name if name in ('ping', 'tracert', 'traceroute', 'tracepath') else original(name, *args, **kwargs)


def read(path=FILE, missing=None):
    for _ in range(200):
        try:
            with open(path, encoding='utf-8') as file:
                return json.load(file)
        except FileNotFoundError:
            if missing is not None:
                return missing
        except (ValueError, OSError):
            pass
        time.sleep(0.005)
    raise OSError(path)


def write(data, path=FILE):
    temporary = '%s.%d.%d' % (path, os.getpid(), time.perf_counter_ns())
    with open(temporary, 'w', encoding='utf-8') as file:
        json.dump(data, file)
    for _ in range(200):
        try:
            return os.replace(temporary, path)
        except OSError:  # Windows, while another process reads it.
            time.sleep(0.005)


def answer(text='', code=0):
    return SimpleNamespace(stdout=text, stderr='', returncode=code)


def bare(network):
    """`ip` shows the route to one address without /32."""
    return network[:-3] if network.endswith('/32') else network


def quick(action, path):
    from pairing_crypto import x25519
    data, name = read(), os.path.basename(path)[:-5]
    if action == 'down':
        data.pop(name, None)
    else:
        with open(path, encoding='utf-8') as file:
            text = file.read()
        field = lambda word: re.findall(r'^%s = (.*)$' % word, text, re.M)
        public = base64.b64encode(x25519(base64.b64decode(field('PrivateKey')[0]))).decode()
        data[name] = {'pub': public, 'port': int((field('ListenPort') or ['51999'])[0]), 'addr': field('Address')[0], 'peers': dict(zip(field('PublicKey'), field('AllowedIPs')))}
    write(data)
    return answer()


def show(words):
    data = read()
    if words[0] == 'interfaces':
        return answer(' '.join(data) + '\n')
    if words[0] not in data:
        raise subprocess.CalledProcessError(1, words)
    link, now = data[words[0]], int(time.time())
    peers, field = link['peers'], words[1]
    if field in ('public-key', 'private-key', 'listen-port'):
        return answer('%s\n' % link.get({'public-key': 'pub', 'private-key': 'priv', 'listen-port': 'port'}[field], ''))
    away = open(FILE + '.dead', encoding='utf-8').read().split() if os.path.exists(FILE + '.dead') else []
    value = {'peers': lambda key: '', 'preshared-keys': lambda key: '(none)', 'endpoints': lambda key: link.get('ep', {}).get(key, '198.51.100.7:5555'), 'persistent-keepalive': lambda key: link.get('ka', {}).get(key, '25'),
             'allowed-ips': lambda key: peers[key].replace(',', ' '), 'latest-handshakes': lambda key: '0' if any(a in peers[key] for a in away) else str(now - 20),
             'transfer': lambda key: '%d\t%d' % (*((5, 5) if link.get('ep', {}).get(key) in read(FILE + '.still', []) else (time.time() % 9999 * 100000, time.time() % 9999 * 90000)),)}[field]  # 100000 and 90000 bytes per second
    return answer(''.join(('%s\t%s' % (key, value(key))).rstrip('\t') + '\n' for key in peers))


def change(name, words):
    data = read()
    link = data[name]
    if words[0] == 'listen-port':
        link['port'] = int(words[1])
    else:
        key, rest = words[1], words[2:]
        given = lambda word: rest[rest.index(word) + 1] if word in rest else None
        if given('persistent-keepalive'):
            link.setdefault('ka', {})[key] = given('persistent-keepalive')
        if given('endpoint'):
            link.setdefault('ep', {})[key] = given('endpoint')
        if 'remove' in rest:
            link['peers'].pop(key, None)
        elif given('allowed-ips') is not None:
            networks = given('allowed-ips').split(',')
            for other in link['peers']:  # WireGuard gives a network to the last peer that asks for it.
                if other != key:
                    link['peers'][other] = ','.join(n for n in link['peers'][other].split(',') if n not in networks)
            link['peers'][key] = ','.join(networks)
    write(data)
    return answer()


REAL_BYTES = __import__('pathlib').Path.read_bytes  # What pretended programs of Windows read with.


def busy_files(names, endings):
    """On Windows a file cannot be opened while another program holds it, for example a virus scanner. This happens to one
    of twenty readings here, so that a part that gives up at once is found in every run and not once a month."""
    import pathlib
    import random
    if os.environ.get('CALM'):  # The version before this one does not know it yet.
        return
    for name in names:
        def held(self, *more, _real=getattr(pathlib.Path, name), **options):
            if self.suffix in endings and random.random() < 0.05:
                raise PermissionError(13, 'in use', str(self))
            return _real(self, *more, **options)
        setattr(pathlib.Path, name, held)


def lan():
    """The networks beside the tunnels: {'port': of the switch, 'links': {name: 'address/length'}}"""
    return read(FILE + '.lan', {'port': 0, 'links': {}})


def on_lan(base):
    """A socket that reaches the pretended LAN. What it broadcasts there goes to the switch of the test, with the name of the cable."""
    import ipaddress
    import socket

    class Wire(base):
        cable = None

        def bind(self, address):
            for name, own in lan()['links'].items() if isinstance(address, tuple) else ():
                if address[0] == own.split('/')[0]:
                    self.cable = name, ipaddress.ip_interface(own).network
                    return super().bind(('127.0.0.1', 0))
            return super().bind(address)

        def connect(self, address):
            """Public DNS servers, where the test has some of its own."""
            own = read(FILE + '.dns', 0) if isinstance(address, tuple) and address[1] == 53 else 0
            return super().connect(('127.0.0.1', own) if own else address)

        def sendto(self, data, address):
            if not self.cable:
                return super().sendto(data, address)
            if not self.getsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST):
                raise PermissionError('broadcast')
            if address[0] != str(self.cable[1].broadcast_address):
                return len(data)  # Nobody there.
            return super().sendto(json.dumps([self.cable[0], address[1]]).encode() + b'\n' + data, ('127.0.0.1', lan()['port']))
    return Wire


def ip(words):
    data = read()
    if 'link' in words:
        return answer()
    if 'address' in words:
        if words[1] == '-4' and words[3] in ('add', 'del') or 'add' in words or 'del' in words:
            link, address = data[words[-1]], words[words.index('address') + 2]
            have = [a for a in link['addr'].split(',') if a]
            link['addr'] = ','.join(have + [address] if 'add' in words else [] if have[:1] == [address] else [a for a in have if a != address])
            write(data)
            return answer()
        return answer(json.dumps([{'ifname': name, 'addr_info': [{'family': 'inet', 'local': a.split('/')[0], 'prefixlen': int(a.split('/')[1])} for a in link['addr'].split(',') if a]}
                                  for name, link in [*data.items(), *((n, {'addr': a}) for n, a in lan()['links'].items())] if words[-1] in (name, 'show')]))
    if 'get' in words:
        return answer(json.dumps([{'dev': 'eth0', 'prefsrc': '10.0.0.24'}]))
    if 'route' in words:
        routes = read(FILE + '.routes', [])
        if 'show' in words:
            return answer(json.dumps([{'dst': bare(net), 'protocol': '187'} for net in routes]))
        network = words[words.index('route') + 2]
        write(sorted(set(routes) | {network} if 'add' in words else set(routes) - {network}), FILE + '.routes')
        return answer()
    return answer('[]')


def iptables(words):
    """`-w 3 -t TABLE ACTION CHAIN ...` on one list of rules."""
    rules, table, action = read(FILE + '.fw', []), words[4], words[5]
    if action == '-S':
        return answer(''.join('-A %s %s\n' % (chain, rule) for name, chain, rule in rules if name == table))
    row = [table, words[6], ' '.join(words[8:] if action == '-I' else words[7:])]
    if action == '-I':
        rules.insert(0, row)
    elif row not in rules:
        raise subprocess.CalledProcessError(1, words)
    elif action == '-D':
        rules.remove(row)
    if action != '-C':
        write(rules, FILE + '.fw')
    return answer()


def run(command, **options):
    words = [str(w) for w in command]
    if words[0] == 'ping':
        return SimpleNamespace(stdout=(('Reply from %s: bytes=32 time=12ms TTL=64\n' % words[-1]) * 4).encode(), returncode=0)
    if words[0] in ('tracert', 'traceroute', 'tracepath'):
        times = '12 ms  12 ms  12 ms' if words[0] == 'tracert' else '12 ms'
        return SimpleNamespace(stdout=('  1  %s  %s\n' % (times, words[-1])).encode(), returncode=0)
    if words[0] not in TOOLS:
        return REAL(command, **options)
    if words[0] == 'wg-quick':
        return quick(words[1], words[2])
    if words[0] == 'wg':
        return show(words[2:]) if words[1] == 'show' else change(words[2], words[3:])
    if words[0] == 'ip':
        return ip(words)
    if words[0] == 'iptables-legacy' and words[1] == '-w':
        return iptables(words)
    if words[0] == 'iptables' and os.environ.get('WG_MODE') == 'controller':
        return answer('-P INPUT ACCEPT\n')
    raise OSError('none')


CONNECT, INSIDE = socket.create_connection, '10.66.0.1'  # The address of the pretended VPS in its VPN.


def connect(address, *more, **options):
    """The VPS is reached inside the tunnel while a tunnel to it is up. Nothing outside of this computer is reached."""
    if address[0] == INSIDE:
        if not any(ipaddress.ip_interface(link['addr'].split(',')[0]).ip in ipaddress.ip_network(INSIDE + '/24', strict=False) for link in read().values() if link['addr']):
            raise TimeoutError('timed out')
        address = ('127.0.0.1', address[1])
    if address[0] not in ('127.0.0.1', 'localhost'):
        raise OSError('Bài thử không gọi ra ngoài')  # Such as asking GitHub for a new version.
    return CONNECT(address, *more, **options)


socket.create_connection = connect


def networks():
    """{interface: [(address, length)]}"""
    return {name: [(str(a.ip), a.network.prefixlen) for a in map(ipaddress.ip_interface, filter(None, link['addr'].split(',')))] for name, link in read().items()}
