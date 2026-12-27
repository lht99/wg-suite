"""Read-only WireGuard runtime collector. Never request `wg ... dump`."""
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from settings import put_in_place
from wgenv import INTERFACE, NETWORK


def atomic_json(path, data):
    path = Path(path)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
            tmp = f.name
            json.dump(data, f, separators=(",", ":"))
        os.chmod(tmp, 0o644)
        put_in_place(tmp, path)
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)


def collect(run=subprocess.run, endpoints=None):
    """`endpoints` is the answer of wg when the caller has just asked for it."""
    def field(name):
        if name == "endpoints" and endpoints is not None:
            return table(endpoints)
        out = run(["wg", "show", INTERFACE, name], capture_output=True, text=True, timeout=8, check=True).stdout
        return table(out)

    def table(out):
        return dict(line.split(None, 1) for line in out.splitlines() if len(line.split(None, 1)) == 2)
    allowed = field("allowed-ips")
    handshakes, endpoints, transfers = field("latest-handshakes"), field("endpoints"), field("transfer")
    peers = []
    for key, nets in allowed.items():
        for item in nets.replace(",", " ").split():
            try:
                net = ipaddress.ip_network(item, strict=True)
                if net.version != 4 or net.prefixlen != 32 or net.network_address not in NETWORK:
                    continue
                rx, tx = map(int, transfers.get(key, "0 0").split())
                peers.append({"wg_ip": str(net.network_address), "handshake": int(handshakes.get(key, "0")),
                              "endpoint": endpoints.get(key, "")[:128], "rx_bytes": rx, "tx_bytes": tx})
            except ValueError:
                continue
    return {"version": 1, "updated_at": int(time.time()), "peers": peers}

