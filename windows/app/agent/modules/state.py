"""Persist the keys this agent manages; never prune manual peers by default."""

import json
import os
import tempfile


STATE_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "managed_peers.json",
)


def load_managed_keys():
    try:
        with open(STATE_FILE, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return set()
    keys = data.get("managed_public_keys") if isinstance(data, dict) else None
    if not isinstance(keys, list) or any(not isinstance(key, str) for key in keys):
        raise ValueError("invalid managed_peers.json; refusing to prune peers")
    return set(keys)


def save_managed_keys(keys):
    directory = os.path.dirname(STATE_FILE)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=directory,
            prefix=".managed-peers-", suffix=".tmp", delete=False,
        ) as handle:
            temp_path = handle.name
            json.dump({"managed_public_keys": sorted(keys)}, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, STATE_FILE)
    finally:
        if temp_path is not None and os.path.exists(temp_path):
            os.unlink(temp_path)
