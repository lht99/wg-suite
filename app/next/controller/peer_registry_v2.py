"""Peers of the chosen WireGuard interface, read only."""
import base64
from contextlib import closing
import ipaddress
import subprocess

from modules.gateway_db import address_orders, db_readonly
from wgenv import DB, INTERFACE, NETWORK  # noqa: F401 - DB is used by the writer.


def wg_field(name):
    """One public field per peer. `wg show ... dump` is avoided: it includes private keys."""
    output = subprocess.run(["wg", "show", INTERFACE, name], capture_output=True, text=True, timeout=15, check=True).stdout
    rows = [line.split("\t", 1) for line in output.splitlines() if line.strip()]
    if any(len(row) != 2 for row in rows):
        raise ValueError("Invalid peer record")
    return dict(rows)


def read_live():
    """({ip: public key}, number of peers that cannot be managed).

    A peer is managed by its single /32 inside the network. Peers with none, or with
    more than one, are left out and counted; they do not stop the others."""
    peers, skipped = {}, 0
    with closing(db_readonly()) as con:  # A gateway that is changing its address has two for a moment. The new one counts once it is used.
        coming = {key: r['new_ip'] for key, r in address_orders(con).items() if r['state'] == 'waiting'}
    for key, allowed in wg_field("allowed-ips").items():
        if len(base64.b64decode(key, validate=True)) != 32:
            raise ValueError("Invalid public key")
        hosts = []
        for item in allowed.replace(",", " ").split():
            try:
                net = ipaddress.ip_network(item, strict=False)
            except ValueError:
                continue
            if net.version == 4 and net.prefixlen == 32 and net.network_address in NETWORK:
                hosts.append(str(net.network_address))
        if len(hosts) == 2 and coming.get(key) in hosts:
            hosts.remove(coming[key])
        if len(hosts) != 1:
            skipped += 1
        elif hosts[0] in peers:
            raise ValueError("Duplicate IP")
        else:
            peers[hosts[0]] = key
    return peers, skipped


def read_managed():
    peers, skipped = read_live()
    if not peers:
        raise ValueError("Empty snapshot rejected")
    return peers, skipped
