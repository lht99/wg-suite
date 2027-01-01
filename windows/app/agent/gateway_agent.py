"""Synchronize controller-approved WireGuard peers on a gateway.

The controller is authoritative for *managed* peers only. Unrelated peers
already present on the WireGuard interface are left untouched by default.
"""

import base64
import binascii
import ipaddress
import json
import os
import time
import hashlib
import hmac
import secrets
import subprocess
import threading

from modules.controller import request_controller
from modules import sync_relay, sync_state, p2p_links
from modules.endpoint_history import load_endpoint_history, save_endpoint_history
from modules.logger import log, set_debug
from modules.peer_health import RxActivity
from modules.planner import compare_peer, normalize_allowed_ips, plan
from modules.state import load_managed_keys, save_managed_keys
from modules.wg_apply import ERRORS, apply
from modules.wg_dump import dump, recent
import store
import pairing_crypto
import route_probe
import peer_checks
from version import VERSION, clean, number
import wg_tunnel


cfg = store.load_config()
set_debug(cfg.get("debug", False))
rx_activity = RxActivity()
route_worker = route_probe.Worker()
SESSION = {"id": None, "key": None, "expires": 0}
CONTROLLER = {"version": ""}  # What it said when this agent registered.
MANAGED_NETWORK = store.managed_network(cfg)


def registration_options():
    options = cfg.get("registration", {"enabled": False})
    if not isinstance(options, dict) or type(options.get("enabled", False)) is not bool:
        raise ValueError("invalid registration options")
    if options.get("enabled", False):
        if options.get("role") not in ("client", "gateway", "dual"):
            raise ValueError("invalid registration role")
        if not isinstance(options.get("key"), str) or len(options["key"]) < 32:
            raise ValueError("missing registration HMAC key")
    return options


def signed_request(payload, key):
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    payload["signature"] = hmac.new(key.encode(), canonical, hashlib.sha256).hexdigest()
    return payload


def local_public_key():
    output = subprocess.run(["wg", "show", cfg["interface"], "public-key"],
                            capture_output=True, text=True, check=True, timeout=10).stdout.strip()
    return _validate_public_key(output)


def registration_peers():
    peers = []
    for key, peer in dump(cfg["interface"]).items():
        allowed = peer["allowed_ips"].split(",")
        if len(allowed) != 1:
            continue
        try:
            network = ipaddress.ip_network(allowed[0], strict=True)
        except ValueError:
            continue
        if network.version == 4 and network.prefixlen == 32:
            peers.append({"public_key": key, "allowed_ips": str(network)})
    # Only for information, and the Controller takes no more than this.
    return sorted(peers, key=lambda item: item["public_key"])[:128]


# Set by the runner: what to do with the answer to a sign-in, or None when this agent cannot keep a new key.
signed_in = None


def register():
    options = registration_options()
    sync_relay.configure()
    ae_private, ae_public = pairing_crypto.new_key()
    relay_port = sync_relay.advertised_port(
        os.environ.get('NAS_MANAGER_BIND', os.environ.get('NAS_WEB_BIND', '127.0.0.1')),
        os.environ.get('NAS_MANAGER_PORT', os.environ.get('NAS_WEB_PORT', '44344')), cfg['wg_ip'])

    def signed(cmd, **extra):
        return signed_request({
            "cmd": cmd, "wg_ip": cfg["wg_ip"],
            "public_key": local_public_key(), "role": options["role"],
            "peers": registration_peers(), "timestamp": int(time.time()),
            "nonce": secrets.token_hex(16), "agent_version": VERSION,
            **({"relay_v": 1, "relay_port": relay_port} if relay_port else {}),
            **extra, **({"want_own_key": True} if signed_in else {}),
        }, options["key"])

    from modules import controller as controller_tcp
    # From 126 the registration itself is encrypted: sealed with this agent's own key, keyed by its public key.
    # 128 forward secrecy: offer an ephemeral x25519 key (agent_register_v3) so the session is keyed from a shared
    # point, not the long-term key. Against a Controller older than 128 (an explicit "unsupported command") fall back
    # to the long-term key (v2) — logged, never silent, and never on an authentication failure.
    payload = signed("agent_register_v3", eph=ae_public.hex())
    result = request_controller(payload, cfg["controller"], cfg["port"], secret=options["key"], label=payload["public_key"])
    if result.get("status") == "error" and "unsupported command" in str(result.get("message")):
        log("REGISTER", "controller has no forward secrecy (v3); using the long-term key (v2)")
        ae_private = None
        payload = signed("agent_register_v2")
        result = request_controller(payload, cfg["controller"], cfg["port"], secret=options["key"], label=payload["public_key"])
    session_id, expires = result.get("session_id"), result.get("session_expires")
    if (result.get("status") != "ok" or not isinstance(session_id, str) or
            len(session_id) < 32 or type(expires) is not int or expires <= int(time.time()) + 60):
        SESSION.update(id=None, key=None, expires=0)
        controller_tcp.ENC.clear()
        controller_tcp.TUNNEL.clear()
        return {"status": "error", "message": str(result.get("message") or "authenticated registration failed")[:200]}
    if ae_private is not None:
        # Finish the forward-secret exchange. The Controller's ephemeral arrives sealed under the long-term key, so a
        # man in the middle cannot swap it; any failure here is fatal — never fall back to the long-term key once
        # forward secrecy was negotiated.
        peer = result.get("eph")
        try:
            controller_eph = bytes.fromhex(peer) if isinstance(peer, str) else b""
            if len(controller_eph) != 32:
                raise ValueError("missing controller ephemeral")
            secret = pairing_crypto.session_dh(ae_private, controller_eph, ae_public, controller_eph,
                                               session_id, payload["public_key"])
        except (ValueError, TypeError):
            SESSION.update(id=None, key=None, expires=0)
            controller_tcp.ENC.clear()
            controller_tcp.TUNNEL.clear()
            return {"status": "error", "message": "forward secrecy handshake failed"}
    else:
        secret = options["key"]
    derived = hmac.new(secret.encode(),
                       ("ops4-session:" + session_id).encode(), hashlib.sha256).hexdigest()
    SESSION.update(id=session_id, key=derived, expires=expires)
    CONTROLLER["version"] = clean(result.get("controller_version")) or ""
    if controller_tcp.ENC.get('id') != session_id:
        controller_tcp.sync_connection.close_all()  # Release the previous session's stream.
    controller_tcp.ENC.clear()
    # 126: always encrypt session commands. 128: use the binary length-framed envelope when the Controller announced
    # it understands frames (a 127 reply omits "frame"), so the wire stays half the size without breaking 127.
    controller_tcp.ENC.update(id=session_id, secret=secret, on=True, frame=(result.get("frame") is True))
    controller_tcp.TUNNEL.clear()
    tunnel_ip = result.get("controller_wg_ip")
    if isinstance(tunnel_ip, str) and tunnel_ip:
        controller_tcp.TUNNEL.update(ip=tunnel_ip)  # Prefer the tunnel for later sync; falls back to the public host.
    sync_relay.configure(options['key'] if result.get('relay_node') == 1 else None,
                         cfg['wg_ip'], cfg['controller'], cfg['port'], tunnel_ip)
    if signed_in:
        signed_in(result, payload["nonce"])
        if not SESSION["id"]:  # It got a key of its own: sign in with that one at once.
            return register()
    return {"status": "ok"}


def verify_export_response(request, response, session_key):
    """Verify the controller's authenticated answer to agent_export_v3."""
    if not isinstance(response, dict) or response.get("status") != "ok":
        return False

    if response.get("export_complete") is not True:
        return False

    if response.get("gateway") != request.get("gateway_ip"):
        return False

    if not isinstance(response.get("peers"), list):
        return False

    auth = response.get("response_auth")
    if not isinstance(auth, dict):
        return False

    if type(auth.get("version")) is not int or auth["version"] != 3:
        return False

    nonce = request.get("nonce")
    timestamp = request.get("timestamp")

    if not isinstance(nonce, str) or len(nonce) != 32:
        return False

    if type(timestamp) is not int:
        return False

    if auth.get("request_nonce") != nonce:
        return False

    if type(auth.get("request_timestamp")) is not int:
        return False

    if auth["request_timestamp"] != timestamp:
        return False

    mac = auth.get("mac")
    if not isinstance(mac, str) or len(mac) != 64:
        return False

    if not isinstance(session_key, str) or not session_key:
        return False

    payload = dict(response)
    payload.pop("response_auth", None)

    envelope = {
        "protocol": "ops4-agent-export-response-v3",
        "request_nonce": nonce,
        "request_timestamp": timestamp,
        "response": payload,
    }

    canonical = json.dumps(
        envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")

    expected = hmac.new(
        session_key.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(expected, mac)


def verify_unchanged(request, response, session_key):
    """Verify the Controller's signed 'your list is unchanged' answer (128 version sync). Same MAC scheme as
    verify_export_response, but the payload carries only the confirmed version, no peer list."""
    if not isinstance(response, dict) or response.get("status") != "ok" or response.get("unchanged") is not True:
        return False
    if response.get("gateway") != request.get("gateway_ip"):
        return False
    if not isinstance(response.get("version"), str) or len(response["version"]) != 32:
        return False
    auth = response.get("response_auth")
    if not isinstance(auth, dict) or type(auth.get("version")) is not int or auth["version"] != 3:
        return False
    nonce, timestamp = request.get("nonce"), request.get("timestamp")
    if not isinstance(nonce, str) or len(nonce) != 32 or type(timestamp) is not int:
        return False
    if auth.get("request_nonce") != nonce or auth.get("request_timestamp") != timestamp:
        return False
    mac = auth.get("mac")
    if not isinstance(mac, str) or len(mac) != 64 or not isinstance(session_key, str) or not session_key:
        return False
    payload = dict(response)
    payload.pop("response_auth", None)
    envelope = {
        "protocol": "ops4-agent-export-response-v3",
        "request_nonce": nonce,
        "request_timestamp": timestamp,
        "response": payload,
    }
    canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    expected = hmac.new(session_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, mac)


_PUSHED = None  # (session, list) that came with the news.
_MADE = 0  # When the Controller made the last list that was used.
_LAST_EXPORT = None  # The last full export this agent verified and applied; reused on an "unchanged" answer (128).
_VERSION = None  # The version hash of _LAST_EXPORT, echoed as "known" so the Controller can answer "unchanged".
_APPLIED_VERSION = None
_APPLIED = threading.Event()


def pushed():
    """The list that came with the news, once, unless a later one was already used."""
    global _PUSHED, _MADE
    found, _PUSHED = _PUSHED, None
    if not found or found[0] != SESSION["id"] or found[1]["made"] <= _MADE:
        return None
    _MADE = found[1]["made"]
    return found[1]


def take_pushed(request, export, session):
    """Keep a list that came with an answer to `request`. A wrong one is left out: the next round asks as always."""
    global _PUSHED
    question = {"cmd": "agent_export_v3", "gateway_ip": request["gateway_ip"], "nonce": request["nonce"], "timestamp": request["timestamp"]}
    if isinstance(export, dict) and type(export.get("made")) is float and verify_export_response(question, export, session["key"]):
        _PUSHED = session["id"], export


def export_gateway():
    global _MADE, _LAST_EXPORT, _VERSION
    if not SESSION["id"] or SESSION["expires"] <= int(time.time()):
        return {"status": "error", "message": "session expired or invalid"}
    ready = pushed()
    if ready:
        _LAST_EXPORT = ready
        _VERSION = ready["version"] if isinstance(ready.get("version"), str) else None
        return ready
    # 128 version sync: tell the Controller which list we already hold. If it is still current it answers "unchanged"
    # (tiny and signed) and we reuse our copy; otherwise it sends the full list, which stays the single source of truth.
    known = _VERSION if (_LAST_EXPORT is not None and isinstance(_VERSION, str)) else None
    payload = signed_request({
        "cmd": "agent_export_v3", "gateway_ip": cfg["wg_ip"],
        "session_id": SESSION["id"], "timestamp": int(time.time()),
        "nonce": secrets.token_hex(16),
        **({"known": known} if known else {}),
    }, SESSION["key"])
    result = request_controller(payload, cfg["controller"], cfg["port"])
    if result.get("status") == "ok" and result.get("unchanged") is True:
        if (known and verify_unchanged(payload, result, SESSION["key"])
                and _LAST_EXPORT is not None and result.get("version") == _VERSION):
            # Reuse the cached list, but take the fresh live "watched" flag so peer-status still ramps at once.
            _LAST_EXPORT = dict(_LAST_EXPORT, watched=result.get("watched"))
            return _LAST_EXPORT
        _LAST_EXPORT, _VERSION = None, None  # Something is off: forget the cache and fetch the full list next beat.
        return {"status": "error", "message": "invalid export response authentication"}
    if result.get("status") == "ok":
        if not verify_export_response(payload, result, SESSION["key"]):
            return {"status": "error", "message": "invalid export response authentication"}
        _MADE = result["made"] if type(result.get("made")) is float else 0
        _LAST_EXPORT = result
        _VERSION = result["version"] if isinstance(result.get("version"), str) else None
    if result.get("status") == "error" and result.get("message") == "session expired or invalid":
        SESSION.update(id=None, key=None, expires=0)
        _LAST_EXPORT, _VERSION = None, None
    return result


def _validate_public_key(value):
    if not isinstance(value, str):
        raise ValueError("invalid controller peer public_key")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid controller peer public_key") from exc
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("invalid controller peer public_key")
    return value


def build_desired(resp):
    """Validate the entire export before a single peer can be changed."""
    peers = resp.get("peers")
    if not isinstance(peers, list):
        raise ValueError("gateway_export requires a peers list")
    keepalive = cfg.get("persistent_keepalive", 25)
    if isinstance(keepalive, bool) or not isinstance(keepalive, int) or not 0 <= keepalive <= 65535:
        raise ValueError("persistent_keepalive must be an integer from 0 to 65535")

    desired = {}
    seen_ips = set()
    for peer in peers:
        if not isinstance(peer, dict):
            raise ValueError("invalid peer object in controller export")
        wg_ip = peer.get("wg_ip")
        if not isinstance(wg_ip, str):
            raise ValueError("invalid wg_ip in controller export")
        try:
            address = ipaddress.ip_address(wg_ip)
        except ValueError as exc:
            raise ValueError("invalid wg_ip in controller export") from exc
        wg_ip = str(address)
        key = _validate_public_key(peer.get("public_key"))
        if key in desired or wg_ip in seen_ips or wg_ip == cfg["wg_ip"]:
            raise ValueError("duplicate peer key/IP or gateway IP in export")
        seen_ips.add(wg_ip)

        endpoint = peer.get("endpoint")
        if endpoint is not None and not isinstance(endpoint, str):
            raise ValueError("invalid endpoint in controller export")
        allowed, raw_allowed = [], peer.get("allowed_ips")
        if not isinstance(raw_allowed, str) or len(raw_allowed) > 1024 or not raw_allowed.isascii():
            raise ValueError("invalid allowed_ips in controller export")
        for route in [wg_ip + "/32", *raw_allowed.split(",")]:
            if not route.strip():
                raise ValueError("peer AllowedIPs must be non-empty CIDR strings")
            try:
                parsed = ipaddress.ip_network(route.strip(), strict=True)
            except ValueError as exc:
                raise ValueError("invalid peer AllowedIPs: " + route[:80]) from exc
            if parsed.version != 4:
                raise ValueError("only IPv4 AllowedIPs are supported")
            if parsed not in allowed:
                allowed.append(parsed)

        desired[key] = {
            "wg_ip": wg_ip,
            "name": label[:80] if isinstance(label := peer.get("label"), str) and label.isprintable() else "",
            "public_key": key,
            "through": through if isinstance(through := peer.get("through"), str) and len(through) <= 1024 and through.isprintable() else "",
            "endpoint": endpoint,
            "allowed_ips": ",".join(map(str, allowed)),
            "persistent_keepalive": keepalive,
            "endpoint_source": peer.get("endpoint_source") if peer.get("endpoint_source") in
                               ("handshake_vps", "p2p_agent", "lan", "ddns", "relay") else None,
        }

    settle_conflicts(desired)
    log("DESIRED", {"count": len(desired)}, level="debug")
    return desired


_CONFLICTS = {}


def settle_conflicts(desired):
    """One network given to two peers costs only that network, not the whole list.

    WireGuard keeps a network with one peer. A smaller network inside a larger one is fine: the more
    exact one wins. A peer never loses its own address; otherwise the lowest VPN address keeps it."""
    global _CONFLICTS
    owners = {p["wg_ip"] + "/32": key for key, p in desired.items()}
    conflicts = {}
    for key, peer in sorted(desired.items(), key=lambda item: ipaddress.ip_address(item[1]["wg_ip"])):
        kept = []
        for route in peer["allowed_ips"].split(","):
            if owners.setdefault(route, key) == key:
                kept.append(route)
            else:
                conflicts[peer["wg_ip"] + " " + route] = {"wg_ip": peer["wg_ip"], "name": peer["name"], "route": route, "owner": desired[owners[route]]["wg_ip"]}
        peer["allowed_ips"] = ",".join(kept)
    if conflicts != _CONFLICTS:
        for name, item in conflicts.items():
            if name not in _CONFLICTS:
                log("ROUTE CONFLICT", item)
        _CONFLICTS = conflicts


def endpoint_policy():
    """Validate the optional recovery window before planning any change."""
    refresh = cfg.get("refresh_stale_endpoints", True)
    threshold = cfg.get("endpoint_stale_after", 120)
    rx_threshold = cfg.get("rx_idle_after", 45)
    if not isinstance(refresh, bool):
        raise ValueError("refresh_stale_endpoints must be a boolean")
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 30:
        raise ValueError("endpoint_stale_after must be an integer >= 30")
    if isinstance(rx_threshold, bool) or not isinstance(rx_threshold, int) or rx_threshold < 15:
        raise ValueError("rx_idle_after must be an integer >= 15")
    return refresh, threshold, rx_threshold


_MISSING_CONFIRMED = {}
_LAST_DESIRED = None
_GIVEN = None  # The list of the Controller, without what was set on this machine.
# The container runner enables this only for the installed active interface.
managed_revocation_allowed = lambda: False


PROBLEMS = {}  # VPN address -> why its parameters are not in use. Told to the Controller.
other_problems = dict  # The runner adds what concerns the routes of this machine.


def problems():
    found = {item["wg_ip"]: "dải %s đã thuộc về %s" % (item["route"], item["owner"]) for item in _CONFLICTS.values()}
    return {ip: str(why)[:300] for ip, why in {**other_problems(), **found, **PROBLEMS}.items()}


def with_local(desired):
    """Set by the runner: adds the networks that were set on this machine."""
    return desired


def own_networks():
    """Set by the runner: {public key: networks} that are not from the Controller."""
    return {}


def sync():
    global _MISSING_CONFIRMED, _LAST_DESIRED, _GIVEN, _APPLIED_VERSION
    log("SYNC START", level="debug")
    try:
        export = export_gateway()
    except Exception:
        _MISSING_CONFIRMED = {}
        raise
    if export.get("status") != "ok":
        _MISSING_CONFIRMED = {}
        log("EXPORT ERROR", export)
        return {"status": "error", "reason": "controller"}
    if export.get('version') != _APPLIED_VERSION:
        _APPLIED_VERSION = None  # A partial apply must never acknowledge the old version.

    # 128: the export response says whether someone is on the live-speeds page, so peer-status reporting ramps to its
    # fast cadence within one sync beat even when its own idle beat was slowed. A 127 Controller omits "watched".
    looked = export.get("watched")
    if looked is True and not WATCHED.is_set():
        WATCHED.set()
        REPORT.set()  # fire a peer-status report at once; the loop then stays fast while watched
    elif looked is False and WATCHED.is_set():
        WATCHED.clear()

    try:
        desired = build_desired(export)
    except ValueError as exc:
        _MISSING_CONFIRMED = {}
        log("EXPORT INVALID", str(exc))
        return {"status": "error", "reason": "invalid export"}

    authoritative = (
        managed_revocation_allowed()
        and registration_options().get("enabled") is True
        and export.get("export_complete") is True
        and export.get("gateway") == cfg["wg_ip"]
        and isinstance(export.get("response_auth"), dict)
    )
    # An unexpectedly empty or unauthenticated response must never wipe peers.
    if not desired and not authoritative and not cfg.get("allow_empty_export", False):
        _MISSING_CONFIRMED = {}
        log("EXPORT EMPTY; SYNC SKIPPED")
        return {"status": "skipped", "reason": "empty export"}

    refresh_stale, stale_after, rx_after = endpoint_policy()
    # If `wg show` fails, dump() raises. No reconciliation is attempted.
    try:
        _GIVEN, desired = desired, with_local(desired)
        # News from the Controller, such as a new address of a client, is compared with WireGuard as it is now.
        current = rx_activity.annotate(dump(cfg["interface"]) if desired != _LAST_DESIRED else recent(cfg["interface"], dump))
        _LAST_DESIRED = desired
    except Exception:
        _MISSING_CONFIRMED = {}
        raise
    managed = load_managed_keys()
    endpoint_history = load_endpoint_history()
    # The controller is authoritative when it announces a NEW endpoint.
    # The first observation establishes a baseline, preserving live roaming.
    updated_controller_endpoints = {
        key for key, peer in desired.items()
        if not peer.get("endpoint_source") and peer.get("endpoint") and key in endpoint_history
        and endpoint_history[key].get("controller_endpoint") != peer["endpoint"]
    }
    observed_endpoint_keys = {key for key, peer in desired.items() if peer.get("endpoint_source")}
    # Only keys previously recorded as managed on this interface may be removed.
    # A completely empty export needs confirmation before bulk removal.
    from nas_revocation import scope
    _MISSING_CONFIRMED, removal_scope = scope(managed, current, desired, authoritative, _MISSING_CONFIRMED)
    # Deleted on the Controller by its administrator: also when this agent does not remember adding it.
    if authoritative and isinstance(export.get("removed"), list):
        removal_scope |= {key for key in export["removed"] if isinstance(key, str) and key in current and key not in desired}
    pending = set(_MISSING_CONFIRMED) - removal_scope
    if pending:
        log("REVOKE PENDING", {"count": len(pending),
                               "allowed_ips": [current[key].get("allowed_ips", "")
                                               for key in pending if key in current]})
    if not desired and not removal_scope and not cfg.get("allow_empty_export", False):
        log("EXPORT EMPTY; SYNC SKIPPED")
        return {"status": "skipped", "reason": "empty export awaiting confirmation"}
    result = plan(
        current, desired, remove_keys=removal_scope,
        manage_endpoints=cfg.get("manage_endpoints", False),
        refresh_stale_endpoints=False,
        endpoint_stale_after=stale_after,
        rx_idle_after=rx_after,
        force_endpoint_keys=updated_controller_endpoints,
        observed_endpoint_keys=observed_endpoint_keys,
    )
    if any(result.values()):
        log("PLAN", {name: len(items) for name, items in result.items()})

    changed = any(result.values())
    outcome = apply(cfg["interface"], result) if changed else {
        "status": "ok", "succeeded": [], "failed": [],
    }
    actual = rx_activity.annotate(dump(cfg["interface"])) if changed else current
    for key in removal_scope:
        if key not in actual:
            log("PEER REVOKED", {"allowed_ips": current[key].get("allowed_ips", "")})

    verified = {
        key for key, peer in desired.items()
        if key in actual and not compare_peer(
            actual[key], peer,
            manage_endpoints=(cfg.get("manage_endpoints", False) or key in updated_controller_endpoints) and key not in observed_endpoint_keys,
            refresh_stale_endpoints=False,
            endpoint_stale_after=stale_after,
            rx_idle_after=rx_after,
        )
    }
    # Retain ownership of a failed deletion so the next sync retries it.
    # A peer added just now is ours even if a detail of it could not be verified yet.
    new_managed = (managed & set(actual)) | verified | {key for key in desired if key in actual and key not in current}
    if new_managed != managed:
        save_managed_keys(new_managed)

    # Persist only meaningful changes: a new controller endpoint, or a newer
    # authenticated handshake (even when it reused the same endpoint).
    next_history = dict(endpoint_history)
    for key in verified:
        if key not in current:
            log("PEER SYNCED", {"wg_ip": desired[key].get("wg_ip"), "name": desired[key].get("name"), "allowed_ips": desired[key].get("allowed_ips")})
        else:
            old_allowed = current[key].get("allowed_ips", "")
            new_allowed = desired[key].get("allowed_ips", "")
            if normalize_allowed_ips(old_allowed) != normalize_allowed_ips(new_allowed):
                log("PEER IP UPDATED", {"wg_ip": desired[key].get("wg_ip"), "name": desired[key].get("name"),
                                         "old": old_allowed, "new": new_allowed})
        old_record = endpoint_history.get(key, {})
        new_record = dict(old_record)
        controller_endpoint = desired[key].get("endpoint")
        if controller_endpoint and new_record.get("controller_endpoint") != controller_endpoint:
            new_record["controller_endpoint"] = controller_endpoint
            log("CONTROLLER ENDPOINT", {"wg_ip": desired[key]["wg_ip"], "name": desired[key].get("name")})
        handshake = actual[key].get("latest_handshake")
        if (isinstance(handshake, int) and not isinstance(handshake, bool)
                and handshake > new_record.get("last_handshake", 0)):
            new_record["last_handshake"] = handshake
            new_record["last_seen_endpoint"] = actual[key].get("endpoint", "")
        if new_record != old_record:
            next_history[key] = new_record
    if next_history != endpoint_history:
        save_endpoint_history(next_history)

    missing = set(desired) - verified
    PROBLEMS.clear()
    PROBLEMS.update({desired[key]["wg_ip"]: ERRORS.get(key) or "WireGuard chưa nhận đúng giá trị" for key in missing if "wg_ip" in desired[key]})
    if changed:
        REPORT.set()
    if outcome["failed"] or missing:
        log("SYNC PARTIAL", {"command_failures": len(outcome["failed"]),
                             "unverified_peers": len(missing)})
        return {"status": "partial", "failed": outcome["failed"],
                "unverified": sorted(missing)}

    _APPLIED_VERSION = export.get('version') if isinstance(export.get('version'), str) else None
    _APPLIED.set()
    log("SYNC OK", {"managed": len(new_managed)})
    return {"status": "ok"}



_LAST_SYNC_ACK = 0.0

def send_sync_ack(cfg, session_id, key, send):
    global _LAST_SYNC_ACK
    if cfg.get("sync_ack_enabled") is not True or not session_id or not key:
        return
    now = time.monotonic()
    if now - _LAST_SYNC_ACK < 300:
        return
    _LAST_SYNC_ACK = now
    try:
        send(signed_request({
            "cmd": "agent_sync_ack_v1", "gateway_ip": cfg["wg_ip"],
            "session_id": session_id, "timestamp": int(time.time()),
            "nonce": secrets.token_hex(16), "state": "sync_ok",
        }, key))
    except Exception:
        pass


MEASURED = 0  # When observed_peers() read the counters, by the clock of this machine.


def observed_peers():
    """Managed peers as WireGuard runs them now, including their AllowedIPs."""
    global MEASURED
    peers, own = [], own_networks()  # The latter are said in `manual`, so that they do not look like a mistake.
    # dump() already reads the transfer counters; no extra wg call.
    current = recent(cfg["interface"], dump, 0.5 if WATCHED.is_set() else 1.9)
    MEASURED = max((p.get("measured", 0) for p in current.values()), default=0)
    for item in current.values():
        stamp = item.get("latest_handshake")
        if type(stamp) is not int or stamp < 0:
            continue
        networks = []
        for allowed in item.get("allowed_ips", "").split(","):
            try:
                networks.append(ipaddress.ip_network(allowed.strip(), strict=True))
            except ValueError:
                continue
        address = next((n.network_address for n in networks if n.version == 4 and
                        n.prefixlen == 32 and n.network_address in MANAGED_NETWORK), None)
        if address is None:
            continue
        peer = {"wg_ip": str(address), "handshake": stamp,
                "rx_bytes": item["transfer_rx"], "tx_bytes": item["transfer_tx"]}
        networks = [n for n in networks if str(n) not in own.get(item["public_key"], ())]
        routes = ",".join(sorted(set(map(str, networks))))
        if len(routes) <= 1024 and len(networks) <= 64:
            peer["allowed_ips"] = routes
        if stamp and item.get("endpoint"):
            peer["endpoint"] = item["endpoint"]
        peer["_public_key"] = item["public_key"]
        peers.append(peer)
    return peers[:256]


def relays():
    """Whether devices reach each other through this machine. The Controller offers that way only then."""
    try:
        path = wg_tunnel.saved(store.ROOT).get(cfg["interface"])
        return bool(path and wg_tunnel.relayed(path))
    except (OSError, ValueError):
        return False


def udp_report():
    """Set by the runner."""
    return None


def address_report():
    """Set by the runner."""
    return None


def wake_report():
    """Set by the runner."""
    return None


def manual_report():
    """Set by the runner."""
    return None


def password_report():
    """Set by the runner."""
    return {}


def report_peer_status():
    """What WireGuard of this machine uses now, and what became of the orders of the Controller."""
    version, peers = CONTROLLER["version"], observed_peers()
    endpoints = {p["wg_ip"]: p.pop("endpoint") for p in peers if "endpoint" in p}
    identities = {p["wg_ip"]: p.pop("_public_key") for p in peers}
    observed_at = int(time.time() - max(0, time.monotonic() - MEASURED)) if MEASURED else 0
    request = signed_request({
        "cmd": "agent_peer_status_v1", "state": "peer_status",
        "gateway_ip": cfg["wg_ip"], "session_id": SESSION["id"],
        "timestamp": int(time.time()), "nonce": secrets.token_hex(16), "peers": peers, "endpoints": endpoints, "measured": int(MEASURED * 1000),
        **({"endpoint_observation_v1": {"at": observed_at, "peers": identities}} if observed_at else {}),
        "problems": problems(), "relay": relays(), "udp": udp_report(), "address": address_report(), "wake": wake_report(),
        **({"manual": manual_report(), **password_report()} if number(version) >= 114 else {}),  # 113 leaves it out.
    }, SESSION["key"])
    answer = request_controller(request, cfg["controller"], cfg["port"])
    WATCHED.set() if answer.get("watched") is True else WATCHED.clear()
    return answer.get("status") == "ok"


WATCHED = threading.Event()  # Somebody looks at the speeds on the page of the Controller.
REPORT = threading.Event()  # Something changed on this machine: tell the Controller now instead of at the next round.


def phase25_peer_status_loop():
    while True:
        REPORT.clear()
        start = time.monotonic()
        try:
            if (cfg.get("registration", {}).get("role") in ("gateway", "dual")
                    and SESSION.get("expires", 0) > int(time.time())):
                report_peer_status()
        except Exception:
            pass
        # Watched (someone is on the live-speeds page): ~1s, for a fresh per-second number. Otherwise the only consumer
        # is the device table (online/offline, handshake age, totals), which tolerates a slower beat, so report less
        # often to cut short TCP connections (128). A local change still reports at once through REPORT, so the table
        # never goes stale on an actual change; only the idle refresh slows.
        idle = max(5, int(cfg.get("sync_interval", 2) or 2))
        REPORT.wait(max(0.2, 1 - (time.monotonic() - start)) if WATCHED.is_set() else idle)

WAKE = threading.Event()  # The Controller has news: sync now instead of at the next interval.


def wait_for_news(known, request=request_controller):
    """One held request. Returns (version to remember, seconds to pause before the next one)."""
    if not SESSION["id"] or SESSION["expires"] <= int(time.time()) + 30:
        return None, 1
    session = dict(SESSION)
    question = signed_request({
        "cmd": "agent_wait_v1", "gateway_ip": cfg["wg_ip"], "session_id": session["id"],
        "timestamp": int(time.time()), "nonce": secrets.token_hex(16), "version": known or "",
        "full": True, "sync_v": 2, "diag_v": 1, "ping_v": 1, "ping_live_v": 1, "checks_v": 1,
        "relay_v": 1, "sync_report": sync_state.report(cfg["wg_ip"]),
        **p2p_links.report(cfg["interface"], MANAGED_NETWORK, cfg["wg_ip"]),
    }, session["key"])
    answer = request(question, cfg["controller"], cfg["port"], 35)
    if answer.get("status") != "ok" or not isinstance(answer.get("version"), str):
        return None, 5  # The normal interval goes on working.
    def send(job, result):
        question = signed_request({"cmd": "agent_route_result_v1", "gateway_ip": cfg["wg_ip"],
            "session_id": session["id"], "timestamp": int(time.time()), "nonce": secrets.token_hex(16),
            "job": job, "result": result}, session["key"])
        request(question, cfg["controller"], cfg["port"], 35)
    peer_checks.accept(answer.get("peer_check"), session["key"], cfg["wg_ip"], question["nonce"], send)
    route_worker.accept(answer.get("diagnostics"), session["key"], cfg["wg_ip"], question["nonce"], send)
    if answer["version"] != known:
        take_pushed(question, answer.get("export"), session)
        WAKE.set()
    return answer["version"], 0.05


def news_loop():
    while True:
        pause = 5
        try:
            known, pause = wait_for_news(_APPLIED_VERSION)
            if known and known != _APPLIED_VERSION:
                _APPLIED.wait(5)
                _APPLIED.clear()
        except Exception:
            pass
        time.sleep(pause)


def main():
    if registration_options().get("enabled", False):
        threading.Thread(target=news_loop, daemon=True).start()
    if cfg.get("peer_status_enabled") is True:
        threading.Thread(target=phase25_peer_status_loop, daemon=True).start()
    registered = False
    while True:
        authenticated = registration_options().get("enabled", False)
        if authenticated and SESSION["expires"] <= int(time.time()) + 60:
            registered = False
        if not registered:
            try:
                registration = register()
                registered = registration.get("status") == "ok"
                if registered:
                    log("REGISTER OK", {"gateway": cfg["wg_ip"]})
                else:
                    log("REGISTER ERROR", registration)
            except Exception as exc:
                log("REGISTER ERROR", repr(exc))
        if authenticated and not registered:
            time.sleep(max(1, cfg.get("sync_interval", 2)))
            continue
        try:
            result = sync()
            if result.get("status") == "ok" and authenticated:
                send_sync_ack(cfg, SESSION["id"], SESSION["key"],
                              lambda req: request_controller(req, cfg["controller"], cfg["port"]))
            if result.get("reason") == "controller":
                registered = False
            elif not authenticated and result.get("status") in ("ok", "partial", "skipped"):
                registered = True
        except Exception as exc:
            log("SYNC ERROR", repr(exc))
        WAKE.wait(max(1, cfg.get("sync_interval", 2)))
        WAKE.clear()


if __name__ == "__main__":
    main()
