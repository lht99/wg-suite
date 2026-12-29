"""Newline-delimited JSON client for the gateway controller."""

import json
import socket

import pairing_crypto
from modules.logger import log


MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # Encrypted responses are hex-encoded (~2x); leave room for a large export.
# Set after a successful register: {'id': session_id, 'secret': key, 'on': True}. From 126 every command but
# enrollment is encrypted and the agent never falls back to plaintext.
ENC = {}
# Preferred sync address inside the tunnel (the Controller's VPN IP), set from the register reply. Tried before the
# public host; on any failure the public host (today's path) is used, so sync keeps working cold or when the tunnel is down.
TUNNEL = {}
TUNNEL_TIMEOUT = 2


def _safe_log(value):
    """Avoid logging authentication material even when debug is enabled."""
    if isinstance(value, dict):
        return {key: ("[REDACTED]" if key.lower() in
                {"signature", "nonce", "session_id", "key", "token", "secret"}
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
    hosts = ([TUNNEL["ip"]] if secret and TUNNEL.get("ip") else []) + [host]
    error = "no controller"
    for where in hosts:
        try:
            if use_frame:
                envelope = pairing_crypto.seal_frame(secret, label, req)
            elif secret:
                envelope = pairing_crypto.sync_seal(secret, label, req)
            else:
                envelope = req
            # On the tunnel address, connect fast (fall back to the public host at once if the tunnel is down) but
            # keep the full read timeout, so a long-poll (held ~20s by the Controller) is not cut off after 2s.
            connect_timeout = TUNNEL_TIMEOUT if (secret and where != host) else timeout
            response = _exchange(envelope, where, port, timeout, connect, connect_timeout, frame=use_frame)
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
            log("TCP RESPONSE", _safe_log(response), level="debug")
            return response
        except (OSError, ValueError, UnicodeError) as exc:
            error = str(exc)
            log("TCP TRY", "%s:%s %s" % (where, port, error), level="debug")
    log("TCP ERROR", error)
    return {"status": "error", "message": error}
