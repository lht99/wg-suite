"""Apply a WireGuard plan and accurately report command failures."""

import subprocess

from modules.logger import log


ERRORS = {}  # public key -> why the last change of this peer was refused.


def run(cmd):
    log("WG APPLY CMD", cmd, level="debug")
    try:
        subprocess.run(
            cmd, check=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        return True
    except (OSError, subprocess.CalledProcessError) as exc:
        ERRORS[cmd[4]] = (getattr(exc, "stderr", "") or "").strip().splitlines()[-1:] or [str(exc)]
        ERRORS[cmd[4]] = ERRORS[cmd[4]][0][:200]
        return False


def refused(peer, key):
    log("APPLY FAILED", {"wg_ip": peer.get("wg_ip"), "name": peer.get("name"), "error": ERRORS.get(key, "")})


def without_secret(interface, key):
    """Whether this peer has no preshared key, which would be lost when it is set up again."""
    try:
        shown = subprocess.run(["wg", "show", interface, "preshared-keys"], check=True, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return any(line.split() == [key, "(none)"] for line in shown.splitlines())


def call_out(interface, peer):
    """Send to a client's new address at once, so that this router lets the client in.

    After a plain change of the endpoint WireGuard waits for the next keepalive and tries a
    handshake at most every five seconds. A peer without a session is therefore set up again, which
    clears that limit. With a session, switching the keepalive off and on sends one packet now."""
    key, keepalive = peer["public_key"], str(peer["persistent_keepalive"])
    start = ["wg", "set", interface, "peer", key]
    full = start + ["endpoint", peer["endpoint"], "allowed-ips", peer["allowed_ips"], "persistent-keepalive"]
    if peer.get("silent") and keepalive != "0" and without_secret(interface, key):
        return run(start + ["remove"]) and run(full + [keepalive])
    return run(full + ["0"]) and (keepalive == "0" or run(start + ["persistent-keepalive", keepalive]))


def apply(interface, result):
    succeeded = []
    failed = []
    ERRORS.clear()

    for peer in result.get("remove", []):
        key = peer["public_key"]
        cmd = ["wg", "set", interface, "peer", key, "remove"]
        if run(cmd):
            succeeded.append(key)
            log("REMOVE OK", {"peer": key})
        else:
            failed.append(key)
            refused(dict(peer, wg_ip=peer.get("allowed_ips", "").split("/")[0]), key)

    for action in ("add", "update"):
        for peer in result.get(action, []):
            key = peer["public_key"]
            if action == "update" and "endpoint" in peer.get("changes", {}) and peer.get("endpoint"):
                if call_out(interface, peer):
                    succeeded.append(key)
                    log("APPLY OK", {"peer": peer.get("wg_ip", key)})
                else:
                    failed.append(key)
                    refused(peer, key)
                continue
            cmd = ["wg", "set", interface, "peer", key]
            # For updates, only set the fields that actually changed.
            # A different roaming endpoint must not be reset indirectly.
            fields = set(peer.get("changes", {})) if action == "update" else {
                "endpoint", "allowed_ips", "persistent_keepalive"
            }
            if "endpoint" in fields and peer.get("endpoint"):
                cmd.extend(["endpoint", peer["endpoint"]])
            if "allowed_ips" in fields:
                cmd.extend(["allowed-ips", peer["allowed_ips"]])
            if "persistent_keepalive" in fields:
                cmd.extend(["persistent-keepalive", str(peer["persistent_keepalive"])])

            if len(cmd) == 5 or run(cmd):
                succeeded.append(key)
                log("APPLY OK", {"peer": peer.get("wg_ip", key)})
            else:
                failed.append(key)
                refused(peer, key)

    return {
        "status": "ok" if not failed else "partial",
        "succeeded": succeeded,
        "failed": failed,
    }
