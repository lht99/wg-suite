"""Newline-delimited JSON client for the gateway controller."""

import json
import socket

from modules.logger import log


MAX_RESPONSE_BYTES = 1024 * 1024


def _safe_log(value):
    """Avoid logging authentication material even when debug is enabled."""
    if isinstance(value, dict):
        return {key: ("[REDACTED]" if key.lower() in
                {"signature", "nonce", "session_id", "key", "token", "secret"}
                else _safe_log(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [_safe_log(item) for item in value]
    return value


def request_controller(req, host, port, timeout=10, connect=socket.create_connection):
    log("TCP REQUEST", _safe_log(req), level="debug")
    try:
        with connect((host, port), timeout=10) as connection:
            connection.settimeout(timeout)
            connection.sendall((json.dumps(req) + "\n").encode("utf-8"))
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
        log("TCP RESPONSE", _safe_log(response), level="debug")
        return response
    except (OSError, ValueError, UnicodeError) as exc:
        log("TCP ERROR", str(exc))
        return {"status": "error", "message": str(exc)}
