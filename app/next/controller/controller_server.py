"""TCP server for agents. Only signed commands and approval requests are accepted.

The older unsigned commands (gateway_add, gateway_remove, dump, ...) are not served:
anyone who could reach the port could use them.
"""
import json
import os
import socketserver
import threading
import time

import agent_enroll
import gateway_address
from logger import log
import mover
from modules.agent_move import agent_move
from modules.agent_registration import agent_export, agent_export_v3, agent_register
from modules.agent_sync_ack import forget, handle_ack
from modules.agent_update import agent_update
from modules.agent_wait import agent_wait
from modules.client_config import client_config, client_wait
from modules.gateway_db import init_db
from modules.gateway_peer_cli import handle_gateway_peer_cli
from modules.sync_diagnostics import SyncDiagnostics

LIMIT, DEADLINE, MAX_OPEN, MAX_PER_SOURCE = 262144, 10, 200, 8
COMMANDS = {
    'agent_register_v2': agent_register, 'agent_export_v2': agent_export, 'agent_export_v3': agent_export_v3,
    'agent_wait_v1': agent_wait, 'client_config_v1': client_config, 'client_wait_v1': client_wait, 'agent_update_v1': agent_update, 'move_v1': mover.serve, 'agent_move_v1': agent_move, 'agent_sync_ack_v1': handle_ack, 'agent_peer_status_v1': handle_ack, 'gateway_peer_cli_v1': handle_gateway_peer_cli,
}
STATS, STATS_LOCK = SyncDiagnostics(log), threading.Lock()


def handle(request, source):
    command = request.get('cmd') if isinstance(request, dict) else None
    if not isinstance(command, str):
        return {'status': 'error', 'message': 'invalid request'}
    if command not in ('move_v1', 'agent_move_v1', 'client_config_v1', 'client_wait_v1') and mover.finished():
        return {'status': 'error', 'message': 'moved to another VPS'}
    if command.startswith('agent_enroll_'):
        return agent_enroll.handle(request, source)
    if command not in COMMANDS:
        return {'status': 'error', 'message': 'unsupported command'}
    try:
        result = COMMANDS[command](request, source) if command == 'move_v1' else COMMANDS[command](request)
    except Exception as exc:
        log('REQUEST ERROR', command, type(exc).__name__)
        result = {'status': 'error', 'message': 'internal error'}
    try:
        with STATS_LOCK:
            while gateway_address.LEFT:
                old = gateway_address.LEFT.pop()
                STATS.rows.pop(old, None)
                STATS.last_file_attempt = float('-inf')  # Tell the page at once, not in half a minute.
                forget(old)
            if command == 'agent_register_v2' and result.get('status') == 'ok':
                STATS.last_file_attempt = float('-inf')  # The version of that agent, at once.
            STATS.observe(request, result)
    except Exception as exc:  # Statistics must never change an answer.
        log('SYNC_STATS ERROR', type(exc).__name__)
    return result


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        end, data = time.monotonic() + DEADLINE, b''
        try:
            while b'\n' not in data:
                self.request.settimeout(max(0.01, end - time.monotonic()))
                part = self.request.recv(8192)
                if not part:
                    break
                data += part
                if len(data) > LIMIT:
                    return
            if not data.strip():
                return
            result = handle(json.loads(data), self.client_address[0])
            self.request.settimeout(DEADLINE)
            self.request.sendall(json.dumps(result, separators=(',', ':')).encode() + b'\n')
        except (OSError, ValueError, RecursionError):
            pass  # Port scanners and broken connections are normal on a public port.


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 64
    allow_reuse_address = os.name == 'posix'

    def __init__(self, address):
        self.open, self.lock = {}, threading.Lock()
        super().__init__(address, Handler)

    def process_request(self, request, address):
        with self.lock:
            busy = sum(self.open.values()) >= MAX_OPEN or self.open.get(address[0], 0) >= MAX_PER_SOURCE
            if not busy:
                self.open[address[0]] = self.open.get(address[0], 0) + 1
        if busy:
            return self.shutdown_request(request)
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            with self.lock:
                self.open[address[0]] -= 1
                if not self.open[address[0]]:
                    del self.open[address[0]]

    def handle_error(self, request, address):
        log('CONNECTION ERROR')


if __name__ == '__main__':
    init_db()
    port = int(os.environ['WG_SYNC_PORT'])
    server = Server((os.environ.get('WG_SYNC_BIND', '0.0.0.0'), port))
    log('CONTROLLER START port', port)
    server.serve_forever()
