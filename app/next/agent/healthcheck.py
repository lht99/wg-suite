"""Healthy when the web page answers and every managed interface is in a good state."""
import json
import os
import socket
import time

import store
import suite


def healthy(directory, now=None):
    now = time.time() if now is None else now
    try:
        data = json.loads(suite.read_text(directory / "health.json"))
        # "setup" means the installer is waiting for the user.
        return (data.get("status") in ("ok", "setup")
                and 0 <= now - data["updated_at"] <= min(3900, data.get("max_age", 120)))
    except (OSError, ValueError, TypeError, KeyError):
        return False


def main():
    from main import target
    if target() == "runner.py":
        return healthy(store.STATE)
    host = os.environ.get("NAS_WEB_BIND", "127.0.0.1")
    try:
        socket.create_connection(("127.0.0.1" if host == "0.0.0.0" else host,
                                  int(os.environ.get("NAS_WEB_PORT", "44344"))), 3).close()
    except OSError:
        return False
    return all(healthy(store.ROOT / i["interface"]) for i in (store.manager() or {}).get("instances", ()))


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
