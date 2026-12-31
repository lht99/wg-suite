"""Bounded, single-hop transport for opaque encrypted sync frames."""
import hashlib
import hmac
import ipaddress
import json
import struct
import time

import pairing_crypto

MAX_FRAME = 1024 * 1024
MAX_TICKET = 1024
PATH = '/api/sync-relay-v1'


def _mac(key, body):
    return hmac.new(key.encode(), b'wg-sync-relay-v1:' + body, hashlib.sha256).hexdigest()


def ticket(key, source, node, expires):
    body = json.dumps([source, node, expires], separators=(',', ':')).encode()
    return body.decode() + '.' + _mac(key, body)


def verify(key, value, node, frame, now=None):
    now = int(time.time()) if now is None else now
    try:
        body, tag = value.rsplit('.', 1)
        if not hmac.compare_digest(_mac(key, body.encode()), tag):
            return False
        source, target, expires = json.loads(body)
        return (target == node and type(expires) is int and now <= expires <= now + 180
                and isinstance(source, str) and source == pairing_crypto.frame_sid(frame)
                and len(frame) <= MAX_FRAME and pairing_crypto.frame_length(frame) == len(frame))
    except (ValueError, TypeError, UnicodeError, AttributeError):
        return False


def pack(value, frame):
    raw = value.encode()
    if not 0 < len(raw) <= MAX_TICKET or len(frame) > MAX_FRAME:
        raise ValueError('invalid relay size')
    return struct.pack('>H', len(raw)) + raw + frame


def unpack(data):
    if len(data) < 3 or len(data) > 2 + MAX_TICKET + MAX_FRAME:
        raise ValueError('invalid relay size')
    size = struct.unpack('>H', data[:2])[0]
    if not 0 < size <= MAX_TICKET or len(data) <= 2 + size:
        raise ValueError('invalid relay ticket')
    return data[2:2 + size].decode(), data[2 + size:]


def vpn_address(value):
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value)
        return str(address) if address.version == 4 and not (
            address.is_loopback or address.is_multicast or address.is_unspecified or address.is_link_local) else None
    except ValueError:
        return None
