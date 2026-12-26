"""Authenticated peer administration scoped to one controller gateway."""

import hashlib
import hmac
import json
import re
from threading import Lock
import time

from peer_cli_v2 import gateway_peers
from peer_permissions_v2 import change_permission, valid_ip
from wgenv import DATA

KEY_FILE = DATA / "gateway_cli_keys.json"
_SEEN = {}
_LOCK = Lock()


def signature(message, key):
    data = json.dumps(message, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hmac.new(bytes.fromhex(key), data.encode("ascii"), hashlib.sha256).hexdigest()


def authenticate(request, gateway):
    try:
        keys = json.loads(KEY_FILE.read_text(encoding="utf-8"))
        key = keys[gateway]
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("Gateway CLI authentication failed") from None
    supplied = request.get("signature")
    if not isinstance(key, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", key):
        raise ValueError("Gateway CLI authentication failed")
    body = {name: value for name, value in request.items() if name != "signature"}
    if not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied):
        raise ValueError("Gateway CLI authentication failed")
    if not hmac.compare_digest(supplied, signature(body, key)):
        raise ValueError("Gateway CLI authentication failed")
    now = int(time.time())
    timestamp, nonce = request.get("timestamp"), request.get("nonce")
    if type(timestamp) is not int or abs(now - timestamp) > 60:
        raise ValueError("Gateway CLI request expired")
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise ValueError("Invalid Gateway CLI nonce")
    with _LOCK:
        for entry, expires in tuple(_SEEN.items()):
            if expires < now:
                del _SEEN[entry]
        if (gateway, nonce) in _SEEN or len(_SEEN) >= 4096:
            raise ValueError("Repeated request or gateway CLI busy")
        _SEEN[gateway, nonce] = timestamp + 60
    return key


def handle_gateway_peer_cli(request):
    try:
        gateway = valid_ip(request.get("gateway_ip"))
        key = authenticate(request, gateway)
    except (ValueError, TypeError):
        return {"status": "error", "message": "Gateway CLI authentication failed"}
    try:
        operation = request.get("operation")
        if operation == "list":
            result = gateway_peers(gateway)
        elif operation in ("register", "unregister"):
            peer = valid_ip(request.get("peer_ip"))
            if peer == gateway:
                raise ValueError("Gateway cannot manage itself")
            result = change_permission(operation, peer, gateway, gateway_only=True)
        else:
            raise ValueError("Unsupported gateway operation")
    except (ValueError, TypeError) as exc:
        result = {"status": "error", "message": str(exc)}
    reply = {"cmd": "gateway_peer_cli_reply_v1", "nonce": request["nonce"], "result": result}
    return {**reply, "signature": signature(reply, key)}


def seal_gateway_key(gateway, public_key, nonce):
    """Return a provisioned key encrypted for this WireGuard identity."""
    import base64
    from contextlib import closing
    import sqlite3

    try:
        key = json.loads(KEY_FILE.read_text(encoding="utf-8"))[gateway]
    except (OSError, KeyError, ValueError, TypeError):
        return None
    if not isinstance(key, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", key):
        return None
    with closing(sqlite3.connect(str(KEY_FILE.with_name("gateway.db")), timeout=5)) as connection:
        active = connection.execute("""
            SELECT 1 FROM gateways g JOIN wg_peer_registry r
              ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key AND r.active=1
            WHERE g.wg_ip=? AND g.public_key=? AND g.role='gateway'
        """, (gateway, public_key)).fetchone()
    if not active:
        return None
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    import os
    context = ("wg-gateway-cli-enrollment-v1:" + gateway + ":" + nonce).encode("ascii")
    ephemeral = X25519PrivateKey.generate()
    peer = X25519PublicKey.from_public_bytes(base64.b64decode(public_key, validate=True))
    wrapping_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context).derive(
        ephemeral.exchange(peer)
    )
    iv = os.urandom(12)
    return {
        "ephemeral": base64.b64encode(ephemeral.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(AESGCM(wrapping_key).encrypt(
            iv, bytes.fromhex(key), context)).decode("ascii"),
    }


def provision(gateway):
    import os
    import secrets

    gateway = valid_ip(gateway)
    if KEY_FILE.exists():
        keys = json.loads(KEY_FILE.read_text(encoding="utf-8"))
    else:
        keys = {}
    if gateway in keys:
        raise ValueError("Gateway key already exists")
    keys[gateway] = secrets.token_hex(32)
    temporary = KEY_FILE.with_name(KEY_FILE.name + "." + secrets.token_hex(8))
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(keys, file, indent=2)
        temporary.replace(KEY_FILE)
    finally:
        temporary.unlink(missing_ok=True)
    print(keys[gateway])


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Provision a gateway CLI key as the controller service user")
    parser.add_argument("gateway_ip")
    args = parser.parse_args()
    provision(args.gateway_ip)
