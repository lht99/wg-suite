"""Plan changes without taking ownership of unrelated WireGuard peers."""

import time

from modules.logger import log


def normalize_allowed_ips(value):
    if not value or value == "(none)":
        return set()
    if isinstance(value, str):
        return {item.strip() for item in value.split(",") if item.strip()}
    raise ValueError("allowed_ips must be a string")


def normalize_keepalive(value):
    if value is None or str(value).lower() in ("", "off", "0"):
        return 0
    number = int(value)
    if number < 0 or number > 65535:
        raise ValueError("persistent_keepalive out of range")
    return number


def compare_peer(current, desired, manage_endpoints=False,
                 refresh_stale_endpoints=True, endpoint_stale_after=120,
                 rx_idle_after=45, now=None):
    changes = {}
    # WireGuard learns roaming endpoints from authenticated packets. Preserve
    # that learned address while inbound traffic continues. Recover a stale
    # endpoint only after both handshake AND received traffic have gone quiet.
    new_endpoint = desired.get("endpoint")
    old_endpoint = current.get("endpoint")
    if new_endpoint and new_endpoint != old_endpoint:
        update_endpoint = manage_endpoints or not old_endpoint
        if not update_endpoint and refresh_stale_endpoints:
            handshake = current.get("latest_handshake")
            rx_idle_for = current.get("rx_idle_for")
            # Missing/invalid handshake data must not justify overwriting an
            # otherwise known roaming endpoint. New processes must observe
            # an actual receive-quiet interval before changing it.
            if (isinstance(handshake, int) and not isinstance(handshake, bool) and handshake >= 0
                    and isinstance(rx_idle_for, (int, float)) and not isinstance(rx_idle_for, bool)
                    and rx_idle_for >= rx_idle_after):
                current_time = time.time() if now is None else now
                update_endpoint = (handshake == 0 or
                                   current_time - handshake >= endpoint_stale_after)
        if update_endpoint:
            changes["endpoint"] = {"old": old_endpoint, "new": new_endpoint}

    old_allowed = normalize_allowed_ips(current.get("allowed_ips"))
    new_allowed = normalize_allowed_ips(desired.get("allowed_ips"))
    if old_allowed != new_allowed:
        changes["allowed_ips"] = {
            "old": ",".join(sorted(old_allowed)),
            "new": ",".join(sorted(new_allowed)),
        }

    old_keepalive = normalize_keepalive(current.get("persistent_keepalive"))
    new_keepalive = normalize_keepalive(desired.get("persistent_keepalive"))
    if old_keepalive != new_keepalive:
        changes["persistent_keepalive"] = {
            "old": old_keepalive, "new": new_keepalive,
        }
    return changes


def plan(current, desired, remove_keys=None, manage_endpoints=False,
         refresh_stale_endpoints=True, endpoint_stale_after=120,
         rx_idle_after=45, now=None, force_endpoint_keys=None, observed_endpoint_keys=None):
    """Only keys explicitly included in remove_keys may be deleted."""
    result = {"add": [], "update": [], "remove": []}
    removable = set(remove_keys or ())
    force_endpoint_keys = set(force_endpoint_keys or ())
    observed_endpoint_keys = set(observed_endpoint_keys or ())

    for key, peer in desired.items():
        old = current.get(key)
        if old is None:
            result["add"].append(peer)
            log("PEER ADD", {"wg_ip": peer.get("wg_ip"), "name": peer.get("name"), "allowed_ips": peer.get("allowed_ips")})
            continue
        changes = compare_peer(
            old, peer, manage_endpoints=(manage_endpoints or key in force_endpoint_keys) and key not in observed_endpoint_keys,
            refresh_stale_endpoints=refresh_stale_endpoints or key in observed_endpoint_keys,
            endpoint_stale_after=endpoint_stale_after,
            rx_idle_after=rx_idle_after, now=now,
        )
        if changes:
            item = peer.copy()
            item["changes"] = changes
            handshake = old.get("latest_handshake")
            # Without a session there is nothing to lose by starting afresh; see wg_apply.
            item["silent"] = type(handshake) is int and (time.time() if now is None else now) - handshake > 180
            result["update"].append(item)
            safe = {k: v for k, v in changes.items() if k != "endpoint"}
            if "endpoint" in changes:
                safe["endpoint"] = {"old": bool(changes["endpoint"]["old"]), "new": True}
            log("PEER UPDATE", {"wg_ip": peer.get("wg_ip"), "name": peer.get("name"), "changes": safe})

    for key, peer in current.items():
        if key not in desired and key in removable:
            result["remove"].append(peer)
            log("PEER REMOVE", {"allowed_ips": peer.get("allowed_ips")})

    log("PLAN RESULT", {kind: len(rows) for kind, rows in result.items()}, level="debug")
    return result
