"""A name for the place of a gateway, like a DDNS name, instead of the address that this VPS sees for it.

A phone keeps what its QR code said. With a name it finds the gateway again after the provider gave that place another
address. It goes into QR codes and files. Agents get the address itself, which they hear of whenever it changes. When public
DNS servers say another address than the one that is really in use, that one is used, and the page of the QR code says so.
"""
import ipaddress
import re
import secrets
import socket
import struct
import time

import settings
from settings import Invalid

NAME = r'(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+'
SERVERS, FRESH = ('1.1.1.1', '8.8.8.8', '9.9.9.9'), 60
_KNOWN = {}  # Name -> (when, addresses or None).


def answer_of(data, number):
    """The IPv4 addresses in an answer of a DNS server. An empty set: the name has none."""
    if len(data) < 12 or data[:2] != number or not data[2] & 128 or data[3] & 15 not in (0, 3):
        raise ValueError('answer')
    questions, answers, at, found = *struct.unpack('>HH', data[4:8]), 12, set()

    def skip(place):
        while data[place]:
            if data[place] >= 192:
                return place + 2
            place += data[place] + 1
        return place + 1
    for _ in range(questions):
        at = skip(at) + 4
    for _ in range(answers):
        at = skip(at)
        kind, _, _, length = struct.unpack('>HHIH', data[at:at + 10])
        if kind == 1 and length == 4:
            found.add(str(ipaddress.IPv4Address(data[at + 10:at + 14])))
        at += 10 + length
    return found


def ask(name, server, wait=2, port=53):
    number = secrets.token_bytes(2)
    question = number + bytes.fromhex('01000001000000000000') + b''.join(bytes([len(p)]) + p.encode() for p in name.rstrip('.').split('.')) + b'\0' + bytes.fromhex('00010001')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
        link.settimeout(wait)
        link.connect((server, port))
        link.send(question)
        return answer_of(link.recv(2048), number)


def look(name):
    """What public DNS servers say, or None when none of them can be asked. Not the DNS of this VPS: it may keep old answers."""
    for server in SERVERS:
        try:
            return ask(name, server)
        except (OSError, ValueError, IndexError, struct.error):
            continue
    return None


def addresses(name):
    """The addresses of this name, not older than a minute, or None."""
    try:
        return {str(ipaddress.IPv4Address(name))}
    except ValueError:
        name = name.lower()
    known = _KNOWN.get(name)
    if not known or time.monotonic() - known[0] >= FRESH:
        known = _KNOWN[name] = time.monotonic(), look(name)
    return known[1]


def chosen(key):
    try:
        return (settings.read('settings.json') or {}).get('gateway_hosts', {}).get(key)
    except (OSError, ValueError):
        return None


def endpoint(gateway):
    """(address for a configuration, what to say about the name). `gateway['endpoint']` is what this VPS sees now."""
    own, seen = chosen(gateway['public_key']), gateway['endpoint']
    if not own:
        return seen, None
    seen_at, _, seen_port = seen.rpartition(':')
    port = own.get('port') or seen_port
    # The port that the router of that place gave the gateway. No port has to be forwarded: both sides open their own router.
    # Only where it differs from the port of the machine does the name not work inside the LAN.
    shifted = int(seen_port) if not own.get('port') and seen_port.isdigit() and gateway.get('lan_port') and int(seen_port) != gateway['lan_port'] else 0
    result = {'host': own['host'], 'port': own.get('port') or 0, 'seen': seen_at, 'used': False, **({'shifted': shifted, 'inside': gateway['lan_port']} if shifted else {})}
    if not port:
        return seen, dict(result, state='away')
    named = '%s:%s' % (own['host'], port)
    if not seen:  # Nothing to compare with. The name is the better guess for a gateway that is away.
        return named, dict(result, state='away', used=True)
    found = addresses(own['host'])
    if found is None or seen_at in found:  # Only a name that is known to lead elsewhere is not used.
        return named, dict(result, state='ok' if found else 'unknown', used=True)
    return seen, dict(result, state='other', found=', '.join(sorted(found)[:3]))


def choose(data, gateway, text):
    """(changed settings, line for the journal). An empty name takes it away."""
    text, name = str(text or '').strip().rstrip('.'), gateway['label'] or gateway['wg_ip']
    hosts = {k: v for k, v in data.get('gateway_hosts', {}).items() if k != gateway['public_key']}
    if not text:
        return dict(data, gateway_hosts=hosts), 'Đã bỏ tên DDNS của gateway %s' % name
    host, _, port = text.partition(':')
    if port and not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535):
        raise Invalid('Port phải là số từ 1 đến 65535.')
    try:
        if not ipaddress.IPv4Address(host).is_global:
            raise Invalid('Đây không phải IP public. Để trống thì Controller tự lấy.')
    except ipaddress.AddressValueError:
        if not re.fullmatch(NAME, host) or re.fullmatch(r'[0-9.]+', host):
            raise Invalid('Nhập tên miền, ví dụ nha.duckdns.org, có thể kèm port như nha.duckdns.org:51820.') from None
    hosts[gateway['public_key']] = {'host': host.lower(), 'port': int(port or 0)}
    return dict(data, gateway_hosts=hosts), 'Đã đặt tên DDNS %s cho gateway %s' % (text.lower(), name)
