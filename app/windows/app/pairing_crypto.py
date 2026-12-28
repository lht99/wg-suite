"""Key agreement for approving an agent. Standard library only; the same file runs on
the Controller and on the agent.

The agent commits to its key before it sees the Controller key, so nobody in the
middle can search for keys that give both sides the same confirmation code.
"""
import hashlib
import hmac
import json
import secrets

P = 2 ** 255 - 19


def x25519(private, point=9):
    """RFC 7748 scalar multiplication; `private` and the result are 32 bytes."""
    k = int.from_bytes(private, 'little') & ~7 & ~(128 << 248) | (64 << 248)
    u = point if isinstance(point, int) else int.from_bytes(point, 'little') & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        bit = k >> t & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % P, b * b % P, d * a % P, c * b % P
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, 'little')


def new_key():
    private = secrets.token_bytes(32)
    return private, x25519(private)


def commitment(public, nonce):
    return hashlib.sha256(b'wg-enroll-commit' + public + nonce).hexdigest()


def transcript(wg_ip, public_key, agent, agent_nonce, controller, controller_nonce):
    text = ('wg-enroll-v1|%s|%s|' % (wg_ip, public_key)).encode()
    return hashlib.sha256(text + agent + agent_nonce + controller + controller_nonce).digest()


def code(digest):
    """Eight digits shown on both pages for the user to compare."""
    text = '%08d' % (int.from_bytes(hashlib.sha256(b'code' + digest).digest()[:8], 'big') % 10 ** 8)
    return text[:4] + ' ' + text[4:]


def _keys(private, peer, digest, size):
    shared = x25519(private, peer)
    if not any(shared):
        raise ValueError('invalid peer key')
    root = hmac.new(digest, shared, hashlib.sha256).digest()
    stream = b''
    while len(stream) < size:
        stream += hmac.new(root, b'enc%d' % len(stream), hashlib.sha256).digest()
    return stream[:size], hmac.new(root, b'mac', hashlib.sha256).digest()


def seal(private, peer, digest, secret):
    """Encrypt once. The keys are never reused: every request has fresh key pairs."""
    stream, mac = _keys(private, peer, digest, len(secret))
    data = bytes(a ^ b for a, b in zip(secret, stream))
    return data.hex() + '.' + hmac.new(mac, data, hashlib.sha256).hexdigest()


def unseal(private, peer, digest, sealed):
    data, _, tag = sealed.partition('.')
    data = bytes.fromhex(data)
    if len(data) > 32768:  # With a copy of an earlier machine it is some kilobytes.
        raise ValueError('sealed data too long')
    stream, mac = _keys(private, peer, digest, len(data))
    if not hmac.compare_digest(hmac.new(mac, data, hashlib.sha256).hexdigest(), tag):
        raise ValueError('sealed data was changed')
    return bytes(a ^ b for a, b in zip(data, stream))


def _once(secret, label, size):
    root = hmac.new(secret.encode(), b'wg-wrap:' + label.encode(), hashlib.sha256).digest()
    stream = b''
    while len(stream) < size:
        stream += hmac.new(root, b'enc%d' % len(stream), hashlib.sha256).digest()
    return stream[:size], hmac.new(root, b'mac', hashlib.sha256).digest()


def wrap(secret, label, data):
    """Encrypt for somebody who has the same secret. A label may be used for one text only, so it holds a nonce."""
    stream, mac = _once(secret, label, len(data))
    data = bytes(a ^ b for a, b in zip(data, stream))
    return data.hex() + '.' + hmac.new(mac, data, hashlib.sha256).hexdigest()


def unwrap(secret, label, wrapped, limit=2048):
    data, _, tag = wrapped.partition('.')
    data = bytes.fromhex(data)
    if len(data) > limit:
        raise ValueError('wrapped data too long')
    stream, mac = _once(secret, label, len(data))
    if not hmac.compare_digest(hmac.new(mac, data, hashlib.sha256).hexdigest().encode(), tag.encode()):
        raise ValueError('wrapped data was changed')
    return bytes(a ^ b for a, b in zip(data, stream))


def sync_seal(secret, session_id, obj):
    """Encrypt+authenticate one sync message with the session's shared secret. Standard library only, so it also
    runs on the Windows agent, which has no extra crypto library. The random nonce makes the keystream unique."""
    nonce = secrets.token_hex(16)
    body = wrap(secret, 'sync:%s:%s' % (session_id, nonce), json.dumps(obj, separators=(',', ':'), ensure_ascii=True).encode())
    return {'enc': 1, 'sid': session_id, 'n': nonce, 'c': body}


def sync_open(secret, session_id, envelope, limit=4 * 1024 * 1024):
    """The object inside a sync envelope, or ValueError if it was changed or malformed."""
    nonce = envelope.get('n')
    if not isinstance(nonce, str) or not 1 <= len(nonce) <= 64 or not isinstance(envelope.get('c'), str):
        raise ValueError('bad sync envelope')
    return json.loads(unwrap(secret, 'sync:%s:%s' % (session_id, nonce), envelope['c'], limit).decode())
