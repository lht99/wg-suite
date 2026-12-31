"""Local simulated sync comparison. Run with agent, controller and common on PYTHONPATH.

No WireGuard or external host is used. CPU includes both ends of the simulation.
"""
import argparse
import json
import secrets
import socket
import socketserver
import statistics
import threading
import time
from unittest.mock import patch

import pairing_crypto
import sync_channel
import sync_stream as wire
from modules import controller, sync_connection


def percentiles(values):
    values = sorted(values)
    if not values:
        return []
    return [round(statistics.median(values), 2), round(values[min(len(values) - 1, int(.95 * len(values)))], 2)]


def run(mode, count, idle):
    secret = secrets.token_hex(32)
    changed, lock = threading.Event(), threading.Lock()
    connects, handshakes, applied, errors = [], [], [], []
    start_idle = threading.Barrier(count + 1)
    change_at = [0]

    def dispatch(req, cancelled=None):
        if req.get('cmd') == 'probe':
            return {'status': 'ok'}
        while not changed.wait(.5):
            if cancelled is not None and cancelled.is_set():
                raise OSError('closed')
        return {'status': 'ok', 'version': 'new'}

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                first = wire.exact(self.request, 1)
                if first == wire.MAGIC[:1]:
                    sync_channel.serve(self.request, first, dispatch)
                else:
                    head = first + wire.exact(self.request, pairing_crypto.FRAME_HEAD - 1)
                    frame = head + wire.exact(self.request, pairing_crypto.frame_length(head) - len(head))
                    req = pairing_crypto.open_frame(secret, frame)
                    if req.get('cmd') == 'agent_wait_v1' and not changed.wait(20):
                        reply = {'status': 'ok', 'version': 'old'}
                    else:
                        reply = dispatch(req)
                    self.request.sendall(pairing_crypto.seal_frame(secret, req['session_id'], reply))
            except (OSError, ValueError):
                pass

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        request_queue_size = 128

    def connect(address, timeout):
        sock = socket.create_connection(address, timeout)
        with lock:
            connects.append(1)
        return sock

    hello = wire.hello_client
    def measured_hello(*args):
        begin = time.monotonic()
        result = hello(*args)
        with lock:
            handshakes.append((time.monotonic() - begin) * 1000)
        return result

    with Server(('127.0.0.1', 0), Handler) as server, \
         patch.object(sync_channel, 'lookup', lambda kind, ident: secret), \
         patch.object(wire, 'hello_client', measured_hello):
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]

        def ask(ident, cmd):
            req = {'cmd': 'agent_wait_v1' if cmd == 'wait' else cmd, 'session_id': ident}
            if mode == 'persistent':
                return sync_connection.call('session', ident, secret, [('vps', '127.0.0.1')], port, req, 35, connect)[0]
            if cmd == 'probe':
                begin = time.monotonic()
            frame = pairing_crypto.seal_frame(secret, ident, req)
            reply = controller._exchange(frame, '127.0.0.1', port, 35, connect, frame=True)
            if cmd == 'probe':
                with lock:
                    handshakes.append((time.monotonic() - begin) * 1000)
            return pairing_crypto.open_frame(secret, reply)

        def agent(i):
            try:
                ident = 'sim-%d' % i
                ask(ident, 'probe')
                start_idle.wait(timeout=60)
                while ask(ident, 'wait').get('version') != 'new':
                    pass
                with lock:
                    applied.append((time.monotonic() - change_at[0]) * 1000)
            except Exception as exc:
                with lock:
                    errors.append(type(exc).__name__ + ': ' + str(exc)[:100])

        threads = [threading.Thread(target=agent, args=(i,)) for i in range(count)]
        for thread in threads:
            thread.start()
        start_idle.wait(timeout=60)
        with lock:
            initial = len(connects)
        cpu = time.process_time()
        time.sleep(idle)
        idle_cpu = time.process_time() - cpu
        with lock:
            idle_connections = len(connects) - initial
        change_at[0] = time.monotonic()
        changed.set()
        for thread in threads:
            thread.join(40)
        sync_connection.close_all()
        server.shutdown()
    return {'mode': mode, 'agents': count, 'idle_seconds': idle, 'initial_tcp': initial,
            'idle_tcp_per_agent_minute': round(idle_connections / count / idle * 60, 2),
            'authenticated_handshake_or_legacy_probe_ms_p50_p95': percentiles(handshakes),
            'change_to_simulated_apply_ms_p50_p95': percentiles(applied),
            'idle_process_cpu_seconds': round(idle_cpu, 3), 'applied': len(applied), 'errors': errors[:3]}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--agents', type=int, default=50)
    parser.add_argument('--idle', type=float, default=40)
    args = parser.parse_args()
    for mode in ('legacy', 'persistent'):
        print(json.dumps(run(mode, args.agents, args.idle)), flush=True)
