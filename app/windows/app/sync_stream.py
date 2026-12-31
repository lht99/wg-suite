"""Authenticated, framed sync transport. Each connection uses fresh X25519 keys.

The existing credential authenticates the exchange; per-direction keys and
monotonic frame numbers protect the stream. No credential travels on wire.
"""
import hashlib
import hmac
import json
import secrets
import socket
import struct
import threading
import time

import pairing_crypto

MAGIC = b'\x94WGS'
MAX_FRAME = 4 * 1024 * 1024
MAX_REQUEST = 1024 * 1024
MAX_HELLO = 2048
ROTATE_FRAMES = 4096
ROTATE_SECONDS = 900
HEARTBEAT = 25
DEAD_AFTER = 65
HEADER = struct.Struct('>QQ')
SIZE = struct.Struct('>I')


def mac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(min(size - len(data), 65536))
        if not part:
            raise OSError('stream closed')
        data.extend(part)
    return bytes(data)


def send_blob(sock, data, limit):
    if not 0 < len(data) <= limit:
        raise ValueError('invalid frame size')
    sock.sendall(SIZE.pack(len(data)) + data)


def recv_blob(sock, limit):
    size = SIZE.unpack(exact(sock, 4))[0]
    if not 0 < size <= limit:
        raise ValueError('invalid frame size')
    return exact(sock, size)


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def credential(secret):
    if not isinstance(secret, str) or len(secret) < 32:
        raise ValueError('invalid credential')
    return secret.encode()


def hello_client(sock, kind, ident, secret):
    private, public = pairing_crypto.new_key()
    hello = {'kind': kind, 'id': ident, 'pub': public.hex(), 'random': secrets.token_hex(32)}
    proof = mac(credential(secret), b'wg-stream-client:' + encode(hello)).hex()
    sock.sendall(MAGIC)
    send_blob(sock, encode(dict(hello, proof=proof)), MAX_HELLO)
    reply = json.loads(recv_blob(sock, MAX_HELLO))
    if not isinstance(reply, dict) or set(reply) != {'pub', 'random', 'proof'}:
        raise ValueError('invalid handshake')
    proof = reply.pop('proof')
    transcript = encode(hello) + encode(reply)
    if not isinstance(proof, str) or not hmac.compare_digest(mac(credential(secret), b'wg-stream-server:' + transcript).hex(), proof):
        raise ValueError('invalid handshake')
    return keys(private, reply['pub'], secret, transcript)


def hello_server(sock, lookup):
    hello = json.loads(recv_blob(sock, MAX_HELLO))
    if not isinstance(hello, dict) or set(hello) != {'kind', 'id', 'pub', 'random', 'proof'}:
        raise ValueError('invalid handshake')
    proof = hello.pop('proof')
    if (hello['kind'] not in ('session', 'client') or not isinstance(hello['id'], str)
            or not 1 <= len(hello['id']) <= 128 or not isinstance(hello['random'], str)
            or len(hello['random']) != 64):
        raise ValueError('invalid handshake')
    secret = lookup(hello['kind'], hello['id'])
    if not isinstance(proof, str) or not hmac.compare_digest(mac(credential(secret), b'wg-stream-client:' + encode(hello)).hex(), proof):
        raise ValueError('invalid handshake')
    private, public = pairing_crypto.new_key()
    reply = {'pub': public.hex(), 'random': secrets.token_hex(32)}
    transcript = encode(hello) + encode(reply)
    root = keys(private, hello['pub'], secret, transcript)
    send_blob(sock, encode(dict(reply, proof=mac(credential(secret), b'wg-stream-server:' + transcript).hex())), MAX_HELLO)
    return root, hello['kind'], hello['id']


def keys(private, public, secret, transcript):
    try:
        public = bytes.fromhex(public)
    except (ValueError, TypeError):
        raise ValueError('invalid public key') from None
    if len(public) != 32:
        raise ValueError('invalid public key')
    shared = pairing_crypto.x25519(private, public)
    if not any(shared):
        raise ValueError('invalid public key')
    return mac(credential(secret), b'wg-stream-root:' + shared + hashlib.sha256(transcript).digest())


def crypt(key, nonce, data):
    # HMAC counter stream with independent encryption and authentication keys.
    out = bytearray(len(data))
    for offset in range(0, len(data), 32):
        block = mac(key, nonce + SIZE.pack(offset // 32))
        part = data[offset:offset + 32]
        out[offset:offset + len(part)] = bytes(a ^ b for a, b in zip(part, block))
    return bytes(out)


class Stream:
    def __init__(self, sock, root, client):
        self.sock = sock
        self.send_key = mac(root, b'client' if client else b'server')
        self.recv_key = mac(root, b'server' if client else b'client')
        self.sent = self.received = self.recv_epoch = 0
        self.started = time.monotonic()
        self.lock = threading.Lock()

    @staticmethod
    def subkeys(key, epoch):
        root = mac(key, b'epoch' + struct.pack('>Q', epoch))
        return mac(root, b'enc'), mac(root, b'mac')

    def send(self, value):
        data = encode(value)
        if len(data) + HEADER.size + 32 > MAX_FRAME:
            raise ValueError('frame too large')
        with self.lock:
            epoch = max(self.sent // ROTATE_FRAMES, int((time.monotonic() - self.started) // ROTATE_SECONDS))
            head = HEADER.pack(epoch, self.sent)
            enc, auth = self.subkeys(self.send_key, epoch)
            ct = crypt(enc, head, data)
            send_blob(self.sock, head + ct + mac(auth, head + ct), MAX_FRAME)
            self.sent += 1

    def receive(self, limit=MAX_FRAME):
        frame = recv_blob(self.sock, limit)
        if len(frame) < HEADER.size + 32:
            raise ValueError('short frame')
        head, ct, tag = frame[:HEADER.size], frame[HEADER.size:-32], frame[-32:]
        epoch, seq = HEADER.unpack(head)
        if seq != self.received or epoch < self.recv_epoch or epoch > self.recv_epoch + 2:
            raise ValueError('replayed or invalid frame')
        enc, auth = self.subkeys(self.recv_key, epoch)
        if not hmac.compare_digest(mac(auth, head + ct), tag):
            raise ValueError('invalid frame authentication')
        value = json.loads(crypt(enc, head, ct))
        if not isinstance(value, dict):
            raise ValueError('invalid frame')
        self.received += 1
        self.recv_epoch = epoch
        return value


def close(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()
