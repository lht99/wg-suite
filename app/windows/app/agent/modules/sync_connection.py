"""Reuse an authenticated direct connection when both sides advertise sync v2."""
import hashlib
import random
import secrets
import socket
import threading
import time

import sync_stream as wire

_LOCK = threading.Lock()
_CAPABLE = set()
_CHANNELS = {}
_CONNECT_LOCKS = {}
_RETRY = {}


class Uncertain(OSError):
    """A request may already have reached the Controller."""


def identity(kind, label, secret):
    return kind, label, hashlib.sha256(secret.encode()).digest()


def negotiated(kind, label, secret):
    with _LOCK:
        _CAPABLE.add(identity(kind, label, secret))


def capable(kind, label, secret):
    with _LOCK:
        return identity(kind, label, secret) in _CAPABLE


class Channel:
    def __init__(self, sock, root, path, ms):
        self.sock, self.path, self.ms = sock, path, ms
        self.wire = wire.Stream(sock, root, True)
        self.lock = threading.Lock()
        self.pending = {}
        self.closed = False
        self.stopped = threading.Event()
        sock.settimeout(wire.DEAD_AFTER)
        threading.Thread(target=self.read, daemon=True, name='sync-read').start()
        threading.Thread(target=self.heartbeat, daemon=True, name='sync-heartbeat').start()

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            self.stopped.set()
            for event, _ in self.pending.values():
                event.set()
        wire.close(self.sock)

    def read(self):
        try:
            while True:
                message = self.wire.receive()
                if message.get('type') not in ('response', 'heartbeat'):
                    raise ValueError('invalid response')
                with self.lock:
                    entry = self.pending.get(message.get('id'))
                    if entry:
                        event, box = entry
                        box.append(message)
                        event.set()
        except (OSError, ValueError, RecursionError):
            pass
        finally:
            self.close()

    def exchange(self, message, timeout):
        rid = secrets.token_hex(16)
        event, box = threading.Event(), []
        with self.lock:
            if self.closed or len(self.pending) >= 8:
                raise OSError('stream unavailable')
            self.pending[rid] = event, box
        try:
            self.wire.send(dict(message, id=rid))
            if not event.wait(timeout) or not box:
                raise OSError('stream timeout')
            return box[0]
        except (OSError, ValueError):
            self.close()
            raise
        finally:
            with self.lock:
                self.pending.pop(rid, None)

    def heartbeat(self):
        while not self.stopped.wait(wire.HEARTBEAT):
            try:
                if self.exchange({'type': 'heartbeat'}, wire.DEAD_AFTER - wire.HEARTBEAT).get('type') != 'heartbeat':
                    raise ValueError('invalid heartbeat')
            except (OSError, ValueError):
                self.close()
                return


def call(kind, label, secret, hosts, port, request, timeout, connect=socket.create_connection):
    key = identity(kind, label, secret)
    with _LOCK:
        gate = _CONNECT_LOCKS.setdefault(key, threading.Lock())
    with gate:
        with _LOCK:
            channel = _CHANNELS.get(key)
        if channel is None or channel.closed:
            channel = None
            with _LOCK:
                count, after = _RETRY.get(key, (0, 0))
            if time.monotonic() < after:
                raise OSError('stream reconnect delayed')
            for path, host in hosts:
                sock = None
                try:
                    start = time.monotonic()
                    sock = connect((host, port), 2 if path == 'vpn-controller' else min(timeout, 5))
                    sock.settimeout(10)
                    root = wire.hello_client(sock, kind, label, secret)
                    channel = Channel(sock, root, path, round((time.monotonic() - start) * 1000, 1))
                    break
                except (OSError, ValueError, RecursionError):
                    if sock is not None:
                        wire.close(sock)
            if channel is None:
                with _LOCK:
                    count = min(count + 1, 6)
                    _RETRY[key] = count, time.monotonic() + random.uniform(1, min(60, 2 ** count))
                raise OSError('stream unavailable')
            with _LOCK:
                _CHANNELS[key] = channel
                _RETRY.pop(key, None)
    wait = request.get('cmd') in ('agent_wait_v1', 'client_wait_v1')
    try:
        reply = channel.exchange({'type': 'request', 'body': request}, None if wait else timeout)
    except (OSError, ValueError) as exc:
        channel.close()
        with _LOCK:
            _RETRY[key] = 1, time.monotonic() + random.uniform(5, 15)
        raise Uncertain('stream interrupted') from exc
    if reply.get('type') != 'response' or not isinstance(reply.get('body'), dict):
        channel.close()
        raise ValueError('invalid response')
    return reply['body'], channel.path, channel.ms


def close_all():
    with _LOCK:
        channels = list(_CHANNELS.values())
        _CHANNELS.clear()
        _CAPABLE.clear()
        _CONNECT_LOCKS.clear()
        _RETRY.clear()
    for channel in channels:
        channel.close()
