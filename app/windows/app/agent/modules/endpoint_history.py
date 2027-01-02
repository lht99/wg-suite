"""Safely remember controller endpoints and the last observed peer handshake."""

import json
import os
import tempfile
import time


STATE_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "controller_endpoints.json",
)


def replace_retry(source, target):
    for attempt in range(500):
        try:
            return os.replace(source, target)
        except PermissionError:
            if attempt == 499:
                raise OSError("Không thể lưu lịch sử endpoint vì file bị khóa sau 5 giây")
            time.sleep(0.01)


def load_endpoint_history():
    try:
        with open(STATE_FILE, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("invalid controller_endpoints.json version")
    peers = data.get("peers")
    if not isinstance(peers, dict):
        raise ValueError("invalid controller_endpoints.json peers")
    for key, entry in peers.items():
        if not isinstance(key, str) or not isinstance(entry, dict):
            raise ValueError("invalid controller endpoint history entry")
        endpoint = entry.get("controller_endpoint")
        handshake = entry.get("last_handshake", 0)
        seen = entry.get("last_seen_endpoint", "")
        if (endpoint is not None and not isinstance(endpoint, str)) or (
                isinstance(handshake, bool) or not isinstance(handshake, int) or handshake < 0
        ) or not isinstance(seen, str):
            raise ValueError("invalid controller endpoint history fields")
    return peers


def save_endpoint_history(peers):
    directory = os.path.dirname(STATE_FILE)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=directory,
            prefix=".controller-endpoints-", suffix=".tmp", delete=False,
        ) as handle:
            temp_path = handle.name
            os.fchmod(handle.fileno(), 0o600)
            json.dump({"version": 1, "peers": peers}, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        replace_retry(temp_path, STATE_FILE)
    finally:
        if temp_path is not None and os.path.exists(temp_path):
            os.unlink(temp_path)
