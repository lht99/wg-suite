"""Read only public WireGuard fields; never request a private-key dump."""
import subprocess
import threading
import time

_LATEST, _LOCKS, _GUARD = {}, {}, threading.Lock()


def recent(interface, read=None, age=1.9):
    """A reading that another part of the agent made a moment ago, or a new one.

    Every reading starts five programs. The age is below the two seconds between the rounds of each
    caller, so nobody sees the same reading twice.
    """
    with _GUARD:
        lock = _LOCKS.setdefault(interface, threading.Lock())
    with lock:  # Callers of the same moment wait for one reading.
        moment, peers = _LATEST.get(interface, (None, None))
        if moment is None or not 0 <= time.monotonic() - moment <= age:
            peers = (read or dump)(interface)
        return {key: dict(peer) for key, peer in peers.items()}


def dump(interface):
    if not isinstance(interface, str) or not interface or len(interface) > 15 or not all(
        c.isalnum() or c in "_.-" for c in interface
    ) or interface.startswith("-"):
        raise ValueError("invalid interface")
    moment = time.monotonic()

    def field(name):
        output = subprocess.run(["wg", "show", interface, name], check=True,
                                capture_output=True, text=True, timeout=10).stdout
        result = {}
        for line in output.splitlines():
            parts = line.split(None, 1)
            if len(parts) != 2 or parts[0] in result:
                raise ValueError("invalid WireGuard output")
            result[parts[0]] = parts[1]
        return result
    allowed = field("allowed-ips")
    handshakes, start = field("latest-handshakes"), time.monotonic()
    transfers = field("transfer")
    measured = (start + time.monotonic()) / 2  # A speed needs the time of this one command, not of all five.
    endpoints, keepalives = field("endpoints"), field("persistent-keepalive")
    peers = {}
    for key, ips in allowed.items():
        rx, tx = map(int, transfers[key].split())
        stamp = int(handshakes[key])
        if min(rx, tx, stamp) < 0:
            raise ValueError("invalid WireGuard counters")
        endpoint = endpoints.get(key, "(none)")
        keepalive = keepalives.get(key, "off")
        peers[key] = {"public_key": key, "allowed_ips": "" if ips == "(none)" else
            # `wg show` separates several CIDRs with spaces; the agent uses commas.
            ",".join(ips.replace(",", " ").split()),
            "endpoint": "" if endpoint == "(none)" else endpoint, "latest_handshake": stamp,
            "transfer_rx": rx, "transfer_tx": tx, "persistent_keepalive": keepalive, "measured": measured}
    if moment >= _LATEST.get(interface, (0,))[0]:
        _LATEST[interface] = moment, {key: dict(peer) for key, peer in peers.items()}
    return peers
