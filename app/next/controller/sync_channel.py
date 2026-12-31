"""Persistent direct sync. Relayed requests still use the original envelope."""
from concurrent.futures import ThreadPoolExecutor
from collections import deque
import threading
import time

import sync_stream as wire


def lookup(kind, ident):
    import gateway_keys
    from modules.agent_registration import _SESSIONS, session_secret
    if kind == 'session':
        session = _SESSIONS.get(ident)
        if not session or session[2] <= time.time():
            raise ValueError('expired session')
        return session_secret(ident)
    return gateway_keys.client_key(ident)


def serve(sock, first, dispatch):
    # The caller consumed the magic's first byte with its normal protocol probe.
    if first + wire.exact(sock, len(wire.MAGIC) - len(first)) != wire.MAGIC:
        raise ValueError('invalid stream')
    root, kind, ident = wire.hello_server(sock, lookup)
    stream = wire.Stream(sock, root, False)
    cancelled = threading.Event()
    slots = threading.BoundedSemaphore(8)
    pending, recent, lock = set(), deque(maxlen=256), threading.Lock()
    pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix='sync-request')
    sock.settimeout(wire.DEAD_AFTER)

    def run(rid, request):
        try:
            answer = dispatch(request, cancelled)
            if not cancelled.is_set():
                stream.send({'type': 'response', 'id': rid, 'body': answer})
        except (OSError, ValueError, RecursionError):
            cancelled.set()
            wire.close(sock)
        finally:
            with lock:
                pending.discard(rid)
            slots.release()

    try:
        while not cancelled.is_set():
            message = stream.receive(wire.MAX_REQUEST + 48)
            rid = message.get('id')
            if not isinstance(rid, str) or len(rid) != 32:
                raise ValueError('invalid request id')
            if message.get('type') == 'heartbeat':
                if kind == 'session':
                    lookup(kind, ident)  # Expired sessions cannot keep a connection alive.
                stream.send({'type': 'heartbeat', 'id': rid})
                continue
            request = message.get('body')
            if message.get('type') != 'request' or not isinstance(request, dict):
                raise ValueError('invalid request')
            field = 'session_id' if kind == 'session' else 'public_key'
            if request.get(field) != ident:
                raise ValueError('wrong identity')
            with lock:
                if rid in pending or rid in recent:
                    raise ValueError('duplicate request')
                if not slots.acquire(blocking=False):
                    stream.send({'type': 'response', 'id': rid, 'body': {'status': 'error', 'message': 'busy'}})
                    continue
                pending.add(rid)
                recent.append(rid)
            pool.submit(run, rid, request)
    finally:
        cancelled.set()
        pool.shutdown(wait=False, cancel_futures=False)
