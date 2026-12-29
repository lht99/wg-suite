"""Key agreement for approving an agent. The same file runs on the Controller and on the agent;
it uses only the standard library, except that x25519 prefers the cryptography package's
constant-time implementation where it is installed (Controller, NAS Docker) and falls back to a
pure-Python one otherwise (the Windows agent bundles no crypto library), with identical results.

The agent commits to its key before it sees the Controller key, so nobody in the
middle can search for keys that give both sides the same confirmation code.
"""
import hashlib
import hmac
import json
import secrets
import struct

P = 2 ** 255 - 19


def _x25519_pure(private, point=9):
    """RFC 7748 scalar multiplication; `private` and the result are 32 bytes. Pure-Python fallback."""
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


try:  # Prefer the vetted, constant-time C implementation where it is installed (Controller, NAS Docker).
    from cryptography.hazmat.primitives import serialization as _serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey as _X25519PrivateKey, X25519PublicKey as _X25519PublicKey)

    def x25519(private, point=9):
        """RFC 7748 scalar multiplication, backed by cryptography; identical result to the pure version."""
        key = _X25519PrivateKey.from_private_bytes(bytes(private))
        if isinstance(point, int):
            if point != 9:  # Non-standard base point: only the pure path handles it.
                return _x25519_pure(private, point)
            return key.public_key().public_bytes(_serialization.Encoding.Raw, _serialization.PublicFormat.Raw)
        try:
            return key.exchange(_X25519PublicKey.from_public_bytes(bytes(point)))
        except ValueError:
            return bytes(32)  # A low-order peer key: return all-zero so _keys() rejects it, as the pure path does.
except ImportError:  # The Windows agent bundles no crypto library; the pure implementation runs there.
    x25519 = _x25519_pure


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


# --- Binary length-framed envelope (128+). The same keystream and MAC as the hex envelope above (the label is still
# 'sync:<sid>:<nonce-hex>'), but the ciphertext and MAC travel as raw bytes inside a length-prefixed frame instead of
# hex inside JSON, which roughly halves the bytes on the wire. The frame names its session id and nonce in the clear,
# exactly like the JSON envelope's sid/n, so a receiver looks up the key before it decrypts. The magic's first byte is
# not '{' (0x7b) or whitespace, so a reader tells a binary frame from the newline-JSON a 127 peer still sends. ---
FRAME_MAGIC = b'\x93WGb'
FRAME_HEAD = len(FRAME_MAGIC) + 4  # magic + a 4-byte big-endian payload length


def _pack(secret, label, data):
    stream, mac = _once(secret, label, len(data))
    ct = bytes(a ^ b for a, b in zip(data, stream))
    return ct, hmac.new(mac, ct, hashlib.sha256).digest()


def _unpack(secret, label, ct, tag, limit):
    if len(ct) > limit:
        raise ValueError('framed data too long')
    stream, mac = _once(secret, label, len(ct))
    if not hmac.compare_digest(hmac.new(mac, ct, hashlib.sha256).digest(), tag):
        raise ValueError('framed data was changed')
    return bytes(a ^ b for a, b in zip(ct, stream))


def seal_frame(secret, session_id, obj):
    """One sync message as a binary length-framed envelope: the whole frame, magic and length included."""
    body = json.dumps(obj, separators=(',', ':'), ensure_ascii=True).encode()
    nonce = secrets.token_bytes(16)
    ct, tag = _pack(secret, 'sync:%s:%s' % (session_id, nonce.hex()), body)
    sid = session_id.encode()
    if len(sid) > 255:
        raise ValueError('session id too long')
    payload = bytes([len(sid)]) + sid + nonce + tag + ct
    return FRAME_MAGIC + struct.pack('>I', len(payload)) + payload


def frame_length(header):
    """Total frame size from its first FRAME_HEAD bytes, or ValueError if the magic is wrong."""
    if len(header) < FRAME_HEAD or header[:len(FRAME_MAGIC)] != FRAME_MAGIC:
        raise ValueError('not a binary frame')
    return FRAME_HEAD + struct.unpack('>I', header[len(FRAME_MAGIC):FRAME_HEAD])[0]


def frame_sid(frame):
    """The session id named in a whole frame, without decrypting. ValueError if malformed."""
    payload = frame[FRAME_HEAD:]
    if not payload:
        raise ValueError('bad frame')
    sid_len = payload[0]
    if len(payload) < 1 + sid_len + 16 + 32:
        raise ValueError('bad frame')
    return payload[1:1 + sid_len].decode()


def open_frame(secret, frame, limit=4 * 1024 * 1024):
    """The object inside a whole frame, or ValueError if it was changed or malformed."""
    payload = frame[FRAME_HEAD:]
    if not payload:
        raise ValueError('bad frame')
    sid_len = payload[0]
    off = 1 + sid_len
    if len(payload) < off + 16 + 32:
        raise ValueError('bad frame')
    sid = payload[1:off].decode()
    nonce, tag, ct = payload[off:off + 16], payload[off + 16:off + 48], payload[off + 48:]
    body = _unpack(secret, 'sync:%s:%s' % (sid, nonce.hex()), ct, tag, limit)
    return json.loads(body.decode())


# --- Forward-secret session secret (128+). Registration already proves each side holds the long-term key: the agent
# signs the request with it, and the Controller seals the reply with it. On top of that proof the two sides run a fresh
# ephemeral x25519 exchange and derive the session secret from the shared point, so a later leak of the long-term key
# cannot recover a past session's traffic. A 127 peer sends no ephemeral and keeps using the long-term key directly. ---
def session_dh(private, peer_public, agent_ephemeral, controller_ephemeral, session_id, agent_public_key):
    """The session secret (64 hex chars) both sides derive from one ephemeral exchange. `private` is this side's
    ephemeral private key and `peer_public` the other side's ephemeral public key; both sides pass the same four
    context values in the same order. Raises ValueError on a low-order peer key, so the session is never opened and
    a swapped ephemeral (which also changes the shared point) can never produce a usable secret."""
    shared = x25519(private, peer_public)
    if not any(shared):
        raise ValueError('invalid ephemeral key')
    context = agent_ephemeral + controller_ephemeral + session_id.encode() + b'|' + agent_public_key.encode()
    root = hmac.new(b'ops4-fs-session-v1', shared, hashlib.sha256).digest()
    return hmac.new(root, b'session-secret:' + hashlib.sha256(context).digest(), hashlib.sha256).hexdigest()
