"""Forward opaque frames through the existing agent web listener."""
import hashlib
import http.client
import socket
import threading
import time

import sync_relay_frame as wire

CONFIG = {}
LOCK = threading.Lock()
SLOTS = threading.BoundedSemaphore(2)
SEEN = {}
BUDGET = {'minute': 0, 'bytes': 0}


def configure(key=None, node=None, host=None, port=None, tunnel=None):
    with LOCK:
        CONFIG.clear()
        if key and wire.vpn_address(node) and host and port:
            CONFIG.update(key=key, node=node, host=host, port=port, tunnel=tunnel)
        SEEN.clear()


def advertised_port(bind, port, node):
    try:
        value = int(port)
        return value if bind in ('0.0.0.0', node) and 0 < value < 65536 else None
    except (TypeError, ValueError):
        return None


def forward(data, exchange=None, now=None):
    """Return an encrypted Controller frame. No caller-selected destination."""
    now = time.time() if now is None else now
    value, frame = wire.unpack(data)
    digest = hashlib.sha256(frame).digest()
    if not SLOTS.acquire(blocking=False):
        raise ValueError('relay busy')
    try:
        with LOCK:
            cfg = dict(CONFIG)
            if not cfg or not wire.verify(cfg['key'], value, cfg['node'], frame, int(now)):
                raise ValueError('invalid relay ticket')
            for old, expiry in list(SEEN.items()):
                if expiry < now:
                    del SEEN[old]
            if digest in SEEN or len(SEEN) >= 2048:
                raise ValueError('relay replay or capacity')
            minute = int(now // 60)
            if BUDGET['minute'] != minute:
                BUDGET.update(minute=minute, bytes=0)
            if BUDGET['bytes'] + len(data) > 16 * 1024 * 1024:
                raise ValueError('relay rate limit')
            BUDGET['bytes'] += len(data)
            SEEN[digest] = now + 180
        if exchange is None:
            from modules.controller import _exchange
            def exchange(frame, cfg):
                hosts = [cfg['tunnel']] if cfg.get('tunnel') else []
                for host in hosts + [cfg['host']]:
                    try:
                        return _exchange(frame, host, cfg['port'], 35, socket.create_connection, 3, frame=True)
                    except OSError:
                        continue
                raise OSError('controller unavailable')
        reply = exchange(frame, cfg)
        with LOCK:
            if BUDGET['bytes'] + len(reply) > 16 * 1024 * 1024:
                raise ValueError('relay rate limit')
            BUDGET['bytes'] += len(reply)
        return reply
    finally:
        SLOTS.release()


def serve(handler):
    try:
        size = int(handler.headers.get('Content-Length', '0'))
        if handler.headers.get('Transfer-Encoding') or not 0 < size <= 2 + wire.MAX_TICKET + wire.MAX_FRAME:
            raise ValueError('invalid size')
        handler.connection.settimeout(40)
        data = handler.rfile.read(size)
        if len(data) != size:
            raise ValueError('incomplete frame')
        reply = forward(data)
    except (OSError, ValueError, UnicodeError):
        handler.send_error(403, 'Relay unavailable')
        return
    handler.send_response(200)
    handler.send_header('Content-Type', 'application/octet-stream')
    handler.send_header('Content-Length', str(len(reply)))
    handler.end_headers()
    handler.wfile.write(reply)


def send(route, frame, timeout):
    body = wire.pack(route['ticket'], frame)
    connection = http.client.HTTPConnection(route['ip'], route['port'], timeout=min(3, timeout))
    try:
        started = time.monotonic()
        connection.connect()
        connection.sock.settimeout(timeout)
        ms = round((time.monotonic() - started) * 1000, 1)
        connection.request('POST', wire.PATH, body, {'Content-Type': 'application/octet-stream'})
        response = connection.getresponse()
        if response.status != 200:
            raise OSError('relay refused')
        data = response.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024:
            raise ValueError('relay response too large')
        return data, ms
    finally:
        connection.close()
