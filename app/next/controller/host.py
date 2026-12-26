"""Read-only facts about this machine: interfaces, addresses, ports and the firewall."""
import base64
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import time

import wg_forward

_KNOWN = {}  # What the pages ask every few seconds: name -> (moment, answer).


def remembered(name, seconds, ask):
    moment, answer = _KNOWN.get(name, (None, None))
    if moment is None or time.monotonic() - moment > seconds:
        answer = ask()
        _KNOWN[name] = time.monotonic(), answer
    return answer


def forget():
    """After a change made here."""
    _KNOWN.clear()


def output(*command):
    return subprocess.run(command, capture_output=True, text=True, timeout=10, check=True).stdout


def interfaces():
    """Each WireGuard interface with the client networks it could serve."""
    return [describe(name) for name in output('wg', 'show', 'interfaces').split()]


def interface(name):
    """One interface or None. Its port, key and address rarely change, so they are asked every ten seconds."""
    if name not in output('wg', 'show', 'interfaces').split():
        _KNOWN.pop('interface ' + name, None)
        return None
    return remembered('interface ' + name, 10, lambda: describe(name))


def describe(name):
    row = {'interface': name, 'networks': [], 'udp_port': 0, 'peers': 0, 'public_key': ''}
    try:
        row['peers'] = len(output('wg', 'show', name, 'peers').split())
        row['public_key'] = output('wg', 'show', name, 'public-key').strip()
        row['udp_port'] = int(output('wg', 'show', name, 'listen-port').strip() or 0)
        for link in json.loads(output('ip', '-j', '-4', 'address', 'show', 'dev', name) or '[]'):
            for item in link.get('addr_info', ()):
                if item.get('family') == 'inet':
                    net = ipaddress.ip_interface('%s/%s' % (item['local'], item.get('prefixlen', 32))).network
                    row['networks'].append({'ip': item['local'], 'network': str(net) if 16 <= net.prefixlen <= 30 else ''})
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        pass
    return row


def peer_ips(name, network):
    """{ip: public key} of peers with exactly one /32 in the network, and how many others."""
    peers, others = {}, 0
    for line in output('wg', 'show', name, 'allowed-ips').splitlines():
        key, _, allowed = line.partition('\t')
        hosts = [ipaddress.ip_network(a, strict=False) for a in allowed.replace(',', ' ').split() if '/' in a]
        hosts = [h for h in hosts if h.version == 4 and h.prefixlen == 32 and h.network_address in network]
        if len(hosts) == 1:
            peers[str(hosts[0].network_address)] = key
        else:
            others += 1
    return peers, others


def valid_key(value):
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except (ValueError, TypeError):
        return False


def public_address():
    """(address, whether it is a public one). Asks only the local routing table."""
    try:
        source = json.loads(output('ip', '-j', 'route', 'get', '1.1.1.1'))[0]['prefsrc']
        return source, ipaddress.ip_address(source).is_global
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
        return '', False


def port_free(port, bind='0.0.0.0'):
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name == 'posix':
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind((bind, port))
        probe.listen(1)  # Binding alone can succeed beside a listener.
        return True
    except OSError:
        return False
    finally:
        probe.close()


def udp_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind(('0.0.0.0', port))
            return True
        except OSError:
            return False


def random_port(low=20000, high=32000):
    """A free port below the range Linux uses for outgoing connections."""
    for _ in range(200):
        port = low + secrets.randbelow(high - low)
        if port_free(port):
            return port
    raise OSError('no free port')


def firewall_kind():
    """For pages that ask again and again. The installation always looks itself."""
    return remembered('firewall', 30, firewall)


def firewall():
    """ufw, firewalld, iptables (rules that block by default), open, or unknown."""
    try:
        rules = output('iptables', '-S', 'INPUT')
    except (OSError, subprocess.SubprocessError):
        rules = None
    try:  # Older systems keep their rules where the command above does not look.
        with open('/proc/net/ip_tables_names') as f:
            if 'filter' in f.read().split():
                rules = (rules or '') + output('iptables-legacy', '-S', 'INPUT')
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        tables = output('nft', 'list', 'tables')
    except (OSError, subprocess.SubprocessError):
        tables = None
    if rules and re.search(r'-j ufw6?-', rules):
        return 'ufw'
    if (tables and re.search(r'^table inet firewalld$', tables, re.M)) or (rules and 'INPUT_ZONES' in rules):
        return 'firewalld'
    if rules is None and tables is None:
        return 'unknown'
    if rules and (re.search(r'^-P INPUT (DROP|REJECT)$', rules, re.M) or re.search(r'-j (DROP|REJECT)\b', rules)):
        return 'iptables'
    if tables and any(line.split()[-1] not in ('filter', 'nat', 'mangle', 'raw', 'security')
                      and not line.split()[-1].startswith(('docker', 'wg', 'fail2ban', 'f2b')) for line in tables.split('\n') if line.strip()):
        return 'unknown'  # A hand-written nftables ruleset may filter too.
    return 'open' if rules is not None else 'unknown'


def closed_ports(kind, wanted):
    """Those of [(port, 'tcp' or 'udp')] that the firewall of this machine drops, or None when it cannot be read here."""
    if kind in ('firewalld', 'unknown'):
        return None
    found = {item: wg_forward.port_open(item[1], item[0]) for item in wanted if item[0]}
    return None if None in found.values() else [item for item, is_open in found.items() if not is_open]


NOTES = {'ufw': 'Máy này đang dùng ufw.', 'firewalld': 'Máy này đang dùng firewalld.', 'iptables': 'Máy này chặn bằng iptables.',
         'open': 'Không thấy tường lửa chặn trên máy này.',
         'unknown': 'Không xác định được tường lửa của máy. Hãy mở các port bên dưới theo công cụ bạn đang dùng.'}


def firewall_help(kind, sync_port, udp_port, source='', web_port=0, web_sources=()):
    """Commands to show. The program never runs them."""
    wanted = [(sync_port, 'tcp', [source] if source else [])]
    if udp_port:
        wanted.append((udp_port, 'udp', []))
    if web_port:
        wanted.append((web_port, 'tcp', list(web_sources)))
    commands = []
    for port, protocol, sources in wanted:
        for origin in sources or ['']:
            if kind == 'ufw':
                commands.append('sudo ufw allow %s' % ('from %s to any port %d proto %s' % (origin, port, protocol)
                                                      if origin else '%d/%s' % (port, protocol)))
            elif kind == 'firewalld':
                commands.append("sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=%s port port=%d protocol=%s accept'"
                                % (origin, port, protocol) if origin else
                                'sudo firewall-cmd --permanent --add-port=%d/%s' % (port, protocol))
            elif kind == 'iptables':
                commands.append('sudo iptables -I INPUT %s-p %s --dport %d -j ACCEPT' % ('-s %s ' % origin if origin else '', protocol, port))
    if kind == 'firewalld':
        commands.append('sudo firewall-cmd --reload')
    note = NOTES[kind]
    if kind == 'iptables':
        note += (' Các lệnh dưới đây mất khi khởi động lại máy; trên Debian/Ubuntu lưu bằng “sudo netfilter-persistent save” '
                 '(gói iptables-persistent).')
    return {'kind': kind, 'note': note, 'commands': commands,
            'ports': [{'port': p, 'protocol': proto.upper(), 'sources': s} for p, proto, s in wanted]}
