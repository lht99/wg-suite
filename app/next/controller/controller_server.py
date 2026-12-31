"""TCP server for agents. Only signed commands and approval requests are accepted.

The older unsigned commands (gateway_add, gateway_remove, dump, ...) are not served:
anyone who could reach the port could use them.
"""
import json
import os
import socketserver
import threading
import time

import agent_backup
import agent_enroll
import gateway_address
import pairing_crypto
import sync_stream
import sync_channel
from logger import log
from modules.agent_registration import session_secret, _SESSIONS
import mover
from modules.agent_move import agent_move
from modules.agent_registration import agent_export, agent_export_v3, agent_register
from modules.agent_sync_ack import forget, handle_ack
from modules.agent_update import agent_update
from modules.agent_wait import agent_wait
from modules.client_config import client_config, client_update, client_wait
from modules.gateway_db import init_db
from modules.sync_diagnostics import SyncDiagnostics
from modules import route_diagnostics, sync_relay

# 1 MiB so an encrypted request (hex-encoded, so ~2x) with a large backup still fits; a bad value never crashes startup.
LIMIT, DEADLINE = 1048576, 10


def _limit(name, default, floor):
    try:
        return max(floor, int(os.environ.get(name) or default))
    except (TypeError, ValueError):
        return default


# Many agents and clients can share one public IP (home or office behind one NAT, or CGNAT), and each agent
# holds a long waiting connection, so the per-source cap is generous; both are overridable for big setups.
MAX_OPEN = _limit('WG_SYNC_MAX_OPEN', 256, 16)
MAX_PER_SOURCE = _limit('WG_SYNC_MAX_PER_SOURCE', 64, 8)
BUSY = b'{"status":"error","message":"too many connections from your network"}\n'
COMMANDS = {
    'agent_route_result_v1': route_diagnostics.agent_result, 'client_route_result_v1': route_diagnostics.client_result,
    'agent_register_v2': agent_register, 'agent_register_v3': agent_register, 'agent_export_v2': agent_export, 'agent_export_v3': agent_export_v3,
    'agent_backup_v1': agent_backup.receive, 'agent_wait_v1': agent_wait, 'client_config_v1': client_config, 'client_wait_v1': client_wait, 'client_update_v1': client_update, 'agent_update_v1': agent_update, 'move_v1': mover.serve, 'agent_move_v1': agent_move, 'agent_sync_ack_v1': handle_ack, 'agent_peer_status_v1': handle_ack,
}
STATS, STATS_LOCK = SyncDiagnostics(log), threading.Lock()
# Commands that must be encrypted from 126. move_v1 is the Controller-to-Controller migration channel (its own
# signed protocol between the operator's own VPSes), so it is not gated here.
GATED = set(COMMANDS) - {'move_v1'}
# From version 126 every command but enrollment is encrypted. A known command in the clear comes from an agent
# older than 126; the whole fleet must be on 126 together.
UPGRADE = {'status': 'error', 'message': 'Controller đã lên bản 126 và chỉ nhận agent bản 126. Hãy nâng agent (và tất cả các máy) lên 126.'}


def opened(message):
    """(inner request, seal-the-reply function) for an encrypted envelope. The envelope's `sid` is either a live
    session id (use that session's secret) or, for an encrypted registration, the agent's public key (try the keys
    that may sign for that machine). Raises ValueError when nothing decrypts it."""
    ident = message.get('sid')
    if not isinstance(ident, str):
        raise ValueError('bad envelope')
    if ident in _SESSIONS:
        secret = session_secret(ident)
        return pairing_crypto.sync_open(secret, ident, message), lambda result: pairing_crypto.sync_seal(secret, ident, result)
    import gateway_keys
    # A key-signed command with no session: registration/move use the machine's gateway or shared key; a client-only
    # machine uses its own client key. Try each; decrypting proves possession, like the signature does.
    for candidate in gateway_keys.secrets_of(ident) + [gateway_keys.client_key(ident)]:
        if not candidate or len(candidate) < 32:
            continue
        try:
            inner = pairing_crypto.sync_open(candidate, ident, message)
        except ValueError:
            continue
        return inner, (lambda result, key=candidate: pairing_crypto.sync_seal(key, ident, result))
    raise ValueError('no key for encrypted request')


def opened_frame(frame):
    """(inner request, seal-the-reply function) for a binary length-framed envelope (128+), like opened() for a JSON
    envelope. Frames come only from a live 128 session, so the session id is found first and its secret used."""
    ident = pairing_crypto.frame_sid(frame)
    if ident in _SESSIONS:
        secret = session_secret(ident)
        return pairing_crypto.open_frame(secret, frame), lambda result: pairing_crypto.seal_frame(secret, ident, result)
    import gateway_keys
    for candidate in gateway_keys.secrets_of(ident) + [gateway_keys.client_key(ident)]:
        if not candidate or len(candidate) < 32:
            continue
        try:
            inner = pairing_crypto.open_frame(candidate, frame)
        except ValueError:
            continue
        return inner, (lambda result, key=candidate: pairing_crypto.seal_frame(key, ident, result))
    raise ValueError('no key for encrypted frame')


def handle(request, source, cancelled=None):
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
        if cancelled is not None and command in ('agent_wait_v1', 'client_wait_v1'):
            result = COMMANDS[command](request, cancelled=cancelled)
        else:
            result = COMMANDS[command](request, source) if command == 'move_v1' else COMMANDS[command](request)
        if command in ('agent_register_v2', 'agent_register_v3') and result.get('status') == 'ok':
            try:
                sync_relay.register(request, result)
            except Exception as exc:
                log('RELAY REGISTER ERROR', type(exc).__name__)  # Relay is optional for normal sync.
    except Exception as exc:
        if cancelled is not None and cancelled.is_set():
            return {'status': 'error', 'message': 'stream closed'}
        log('REQUEST ERROR', command, type(exc).__name__)
        result = {'status': 'error', 'message': 'internal error'}
    try:
        with STATS_LOCK:
            while gateway_address.LEFT:
                old = gateway_address.LEFT.pop()
                STATS.rows.pop(old, None)
                STATS.last_file_attempt = float('-inf')  # Tell the page at once, not in half a minute.
                forget(old)
            if command in ('agent_register_v2', 'agent_register_v3') and result.get('status') == 'ok':
                STATS.last_file_attempt = float('-inf')  # The version of that agent, at once.
            STATS.observe(request, result)
    except Exception as exc:  # Statistics must never change an answer.
        log('SYNC_STATS ERROR', type(exc).__name__)
    return result


class Handler(socketserver.BaseRequestHandler):
    def _recv_exactly(self, count, end):
        data = bytearray()
        while len(data) < count:
            self.request.settimeout(max(0.01, end - time.monotonic()))
            part = self.request.recv(min(65536, count - len(data)))
            if not part:
                raise ValueError('connection closed early')
            data.extend(part)
        return bytes(data)

    def handle(self):
        end = time.monotonic() + DEADLINE
        try:
            self.request.settimeout(max(0.01, end - time.monotonic()))
            first = self.request.recv(1)
            if not first:
                return
            if first == sync_stream.MAGIC[:1]:
                sync_channel.serve(self.request, first, lambda req, cancel: handle(req, self.client_address[0], cancel))
            elif first[:1] == pairing_crypto.FRAME_MAGIC[:1]:
                self._handle_frame(first, end)
            else:
                self._handle_json(first, end)
        except (OSError, ValueError, RecursionError):
            pass  # Port scanners and broken connections are normal on a public port.

    def _handle_json(self, data, end):
        data = bytearray(data)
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
        message = json.loads(data)
        self.request.settimeout(DEADLINE)
        if isinstance(message, dict) and message.get('enc'):
            # Encrypted (every command but enrollment, from 126): decrypt with the session or registration key,
            # answer encrypted the same way. The inner request is still signed, so authentication is unchanged.
            try:
                inner, seal = opened(message)
            except ValueError:
                return self.request.sendall(b'{"status":"error","message":"cannot decrypt; upgrade agent to 126"}\n')
            reply = seal(handle(inner, self.client_address[0]))
        elif isinstance(message, dict) and message.get('cmd') in GATED:
            reply = UPGRADE  # A real command in the clear: an agent older than 126. Enrollment and discovery may stay clear.
        else:
            reply = handle(message, self.client_address[0])
        self.request.sendall(json.dumps(reply, separators=(',', ':')).encode() + b'\n')

    def _handle_frame(self, first, end):
        # Binary length-framed envelope (128+): read the fixed header, then the rest of the frame, decrypt, and reply
        # with a frame sealed the same way. Only a live 128 session sends these; fail closed on anything malformed.
        head = bytearray(first)
        while len(head) < pairing_crypto.FRAME_HEAD:
            head += self._recv_exactly(pairing_crypto.FRAME_HEAD - len(head), end)
        total = pairing_crypto.frame_length(bytes(head[:pairing_crypto.FRAME_HEAD]))
        if total > LIMIT:
            return
        frame = bytes(head)
        if total > len(frame):
            frame += self._recv_exactly(total - len(frame), end)
        frame = frame[:total]
        self.request.settimeout(DEADLINE)
        try:
            inner, seal = opened_frame(frame)
        except ValueError:
            return  # Fail-closed: a frame that will not decrypt gets no reply.
        self.request.sendall(seal(handle(inner, self.client_address[0])))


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
            try:  # Say why, so the agent logs a reason instead of a silent drop; then close.
                request.sendall(BUSY)
            except OSError:
                pass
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
