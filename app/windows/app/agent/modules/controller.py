"""Newline-delimited JSON client for the gateway controller."""

import json
import http.client
import random
import socket
import threading
import time

import pairing_crypto
from modules.logger import log
from modules import sync_relay, sync_state, p2p_links, sync_connection
import sync_relay_frame as relay_wire


MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # Encrypted responses are hex-encoded (~2x); leave room for a large export.
# Set after a successful register: {'id': session_id, 'secret': key, 'on': True}. From 126 every command but
# enrollment is encrypted and the agent never falls back to plaintext.
ENC = {}
# Preferred sync address inside the tunnel (the Controller's VPN IP), set from the register reply. Tried before the
# public host; on any failure the public host (today's path) is used, so sync keeps working cold or when the tunnel is down.
TUNNEL = {}
TUNNEL_TIMEOUT = 2
ROUTES = {}
BACKOFF = {}
ROUTE_LOCK = threading.Lock()


def _safe_log(value):
    """Avoid logging authentication material even when debug is enabled."""
    if isinstance(value, dict):
        return {key: ("[REDACTED]" if key.lower() in
                {"signature", "nonce", "session_id", "key", "token", "secret", "ticket", "sync_routes"}
                else _safe_log(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [_safe_log(item) for item in value]
    return value


def _recv_exactly(connection, count):
    data = bytearray()
    while len(data) < count:
        part = connection.recv(min(65536, count - len(data)))
        if not part:
            raise ValueError("controller response ended early")
        data.extend(part)
    return bytes(data)


def _exchange(envelope, host, port, timeout, connect, connect_timeout=None, frame=False):
    """Send one request and read one reply. With frame=True the envelope is a whole binary frame (bytes) and the reply
    is read as a binary frame (returned as bytes); otherwise it is newline-delimited JSON (returned as a dict). The
    reply always mirrors the request's framing."""
    with connect((host, port), connect_timeout if connect_timeout is not None else timeout) as connection:
        connection.settimeout(timeout)  # Read timeout for the whole request: a long-poll must not be cut short.
        if frame:
            connection.sendall(envelope)
            head = _recv_exactly(connection, pairing_crypto.FRAME_HEAD)
            total = pairing_crypto.frame_length(head)
            if total > MAX_RESPONSE_BYTES:
                raise ValueError("controller response exceeds size limit")
            return head + _recv_exactly(connection, total - pairing_crypto.FRAME_HEAD)
        connection.sendall((json.dumps(envelope) + "\n").encode("utf-8"))
        data = bytearray()
        while b"\n" not in data:
            part = connection.recv(4096)
            if not part:
                break
            data.extend(part)
            if len(data) > MAX_RESPONSE_BYTES:
                raise ValueError("controller response exceeds size limit")
    if not data:
        raise ValueError("empty controller response")
    response = json.loads(bytes(data).split(b"\n", 1)[0].decode("utf-8"))
    if not isinstance(response, dict):
        raise ValueError("controller response must be an object")
    return response


def request_controller(req, host, port, timeout=10, connect=socket.create_connection, secret=None, label=None):
    """Send one request. With a key (explicit for registration, or the live session's) the request is sealed and the
    reply must be sealed too — the agent never accepts or sends plaintext for it. Without a key (enrollment only) it
    goes in the clear. A sealed request is tried on the tunnel address first, then the public host."""
    log("TCP REQUEST", _safe_log(req), level="debug")
    from_session = False
    if secret is None and isinstance(req, dict) and ENC.get("on") and req.get("session_id") == ENC.get("id"):
        secret, label = ENC["secret"], req["session_id"]
        from_session = True
    # Binary length-framing (128+) roughly halves the bytes on the wire. Used only on live session commands and only
    # once the Controller has announced it understands frames (ENC['frame']); registration and a 127 Controller keep
    # the hex JSON envelope, so framing is negotiated, never forced.
    use_frame = from_session and ENC.get("frame") is True
    identity = req.get('gateway_ip') or req.get('public_key') if isinstance(req, dict) else None
    tracked = bool(secret and identity and isinstance(req, dict) and req.get('cmd') not in
                   ('agent_register_v2', 'agent_register_v3'))
    hosts = ([('vpn-controller', TUNNEL["ip"])] if secret and TUNNEL.get("ip") else []) + [('vps', host)]
    with ROUTE_LOCK:
        blocked = BACKOFF.get(identity, (0, 0))[1] if tracked else 0
    error = "controller unavailable"
    if blocked > time.monotonic():
        return {"status": "error", "message": error}

    def accept(response, path, node, ms):
        if not isinstance(response, dict):
            raise ValueError('invalid response')
        if secret and label and response.get('status') == 'ok' and response.get('sync_v') == 2:
            sync_connection.negotiated('session' if from_session else 'client', label, secret)
        if tracked:
            sync_state.attempt(identity, path, node, 'ok', ms)
            sync_state.finish(identity, path, node)
            sync_state.acknowledge(identity, response.get('sync_ack'))
            p2p_links.ack(identity, response.get('p2p_ack'))
            with ROUTE_LOCK:
                BACKOFF.pop(identity, None)
                if isinstance(response.get('sync_routes'), list):
                    valid = []
                    for r in response['sync_routes'][:3]:
                        if (isinstance(r, dict) and relay_wire.vpn_address(r.get('ip'))
                                and type(r.get('port')) is int and 0 < r['port'] < 65536
                                and isinstance(r.get('ticket'), str) and len(r['ticket']) <= relay_wire.MAX_TICKET):
                            valid.append(r)
                    ROUTES[identity] = (label, valid)
        log("TCP RESPONSE", _safe_log(response), level="debug")
        return response

    kind = 'session' if from_session else 'client'
    if secret and label and sync_connection.capable(kind, label, secret):
        try:
            response, path, ms = sync_connection.call(kind, label, secret, hosts, port, req, timeout, connect)
            return accept(response, path, None, ms)
        except sync_connection.Uncertain:
            if tracked:
                sync_state.finish(identity)
            return {'status': 'error', 'message': 'controller unavailable'}
        except (OSError, ValueError, UnicodeError):
            # Keep the original encrypted path and node relay available on failure.
            pass

    for path, where in hosts:
        connected = [None]
        def measured_connect(address, timeout):
            begin = time.monotonic()
            connection = connect(address, timeout)
            connected[0] = round((time.monotonic() - begin) * 1000, 1)
            return connection
        try:
            if use_frame:
                envelope = pairing_crypto.seal_frame(secret, label, req)
            elif secret:
                envelope = pairing_crypto.sync_seal(secret, label, req)
            else:
                envelope = req
            # On the tunnel address, connect fast (fall back to the public host at once if the tunnel is down) but
            # keep the full read timeout, so a long-poll (held ~20s by the Controller) is not cut off after 2s.
            connect_timeout = TUNNEL_TIMEOUT if secret else timeout
            response = _exchange(envelope, where, port, timeout, measured_connect, connect_timeout, frame=use_frame)
            if use_frame:
                response = pairing_crypto.open_frame(secret, response, MAX_RESPONSE_BYTES)  # Fail-closed: a plaintext reply has no frame magic and raises.
                if not isinstance(response, dict):
                    raise ValueError("controller response must be an object")
            elif secret:
                if not response.get("enc"):
                    raise ValueError("controller refused encryption")  # Fail-closed: never trust a plaintext reply.
                response = pairing_crypto.sync_open(secret, label, response)
                if not isinstance(response, dict):
                    raise ValueError("controller response must be an object")
            return accept(response, path, None, connected[0])
        except (OSError, ValueError, UnicodeError) as exc:
            reason = 'timeout' if isinstance(exc, TimeoutError) else 'invalid' if isinstance(exc, ValueError) else 'connect'
            if isinstance(exc, ValueError) and str(exc) == 'controller refused encryption':
                error = 'controller refused encryption'
            if tracked:
                sync_state.attempt(identity, path, None, reason)
            log("TCP TRY", path + " " + reason, level="debug")
    # A relay only transports a freshly sealed frame; registration never uses it.
    with ROUTE_LOCK:
        route_label, routes = ROUTES.get(identity, (None, []))
        routes = list(routes) if route_label == label else []
    if tracked and blocked <= time.monotonic():
      for relay in routes[:3]:
        try:
            frame = pairing_crypto.seal_frame(secret, label, req)
            reply, ms = sync_relay.send(relay, frame, timeout)
            return accept(pairing_crypto.open_frame(secret, reply, MAX_RESPONSE_BYTES), 'node-relay',
                          relay['ip'], ms)
        except (OSError, ValueError, UnicodeError, http.client.HTTPException):
            sync_state.attempt(identity, 'node-relay', relay['ip'], 'connect')
    if tracked:
        sync_state.finish(identity)
        with ROUTE_LOCK:
            count = min(BACKOFF.get(identity, (0, 0))[0] + 1, 6)
            BACKOFF[identity] = (count, time.monotonic() + random.uniform(1, min(8, 2 ** count)))
    log("TCP ERROR", error)
    return {"status": "error", "message": error}
