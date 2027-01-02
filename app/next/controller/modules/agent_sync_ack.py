"""Optional authenticated sync reports. Reports never authorize network changes."""
import hmac
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import threading
import time

import agent_backup
import agent_password
from modules import applied
import settings
import traffic
from modules.agent_registration import (_SESSIONS, _claim_nonce, _session_identity_current,
                                        session_key, session_secret, sign_request)
from wgenv import NETWORK as WG_NETWORK

_reports = {}
_REPORT_LOCK = threading.Lock()


def canonical_routes(value):
    """Sorted canonical CIDRs, or ValueError. Observation only: never applied anywhere."""
    if not isinstance(value, str) or not value.isascii() or not 0 < len(value) <= 1024:
        raise ValueError("invalid AllowedIPs")
    parts = value.split(",")
    if len(parts) > 64:
        raise ValueError("too many AllowedIPs")
    return ",".join(sorted({str(ipaddress.ip_network(p.strip(), strict=True)) for p in parts}))


def manual_routes(value):
    """From version 114: networks that were set on that machine itself, or ValueError. Shown, never applied."""
    if not isinstance(value, list) or len(value) > 64:
        raise ValueError("invalid manual routes")
    rows = []
    for row in value:
        if (not isinstance(row, dict) or set(row) != {"network", "peer", "state", "wanted", "detail"} or row["state"] not in ("on", "same", "other", "blocked", "gone", "waiting")
                or not all(isinstance(v, str) and len(v) <= 300 and (not v or v.isprintable()) for v in row.values())):
            raise ValueError("invalid manual route")
        rows.append(dict(row, network=str(ipaddress.IPv4Network(row["network"])), peer=str(ipaddress.IPv4Address(row["peer"])), wanted=row["wanted"] and str(ipaddress.IPv4Address(row["wanted"]))))
    return rows


def remember_routes(old, observed, now):
    """Keep the AllowedIPs last seen for each peer, also after it leaves the gateway."""
    routes = {ip: dict(r, present=False) for ip, r in old.items() if isinstance(r, dict)} if isinstance(old, dict) else {}
    for ip, value in observed.items():
        prior = routes.get(ip, {})
        row = {"allowed_ips": value, "present": True, "seen_at": now,
               "changed_at": prior.get("changed_at", now), "previous": prior.get("previous")}
        if "allowed_ips" in prior and prior["allowed_ips"] != value:
            row.update(changed_at=now, previous=prior["allowed_ips"])
        routes[ip] = row
    if len(routes) > 256:  # Forget the peers that have been gone the longest.
        keep = sorted(routes, key=lambda ip: (routes[ip]["present"], routes[ip].get("seen_at") or 0))[-256:]
        routes = {ip: routes[ip] for ip in keep}
    return routes


def speeds(peer, prior, passed):
    """Bytes per second between two reports, by the clock of that machine. The way to this VPS may be slow for one of them."""
    names = {"rx_bytes": "rx_speed", "tx_bytes": "tx_speed"}
    if not passed:  # An older agent, or the same reading said again.
        peer.update({k: prior[k] for k in names.values() if k in prior} if passed == 0 else {})
    elif passed > 0 and all(type(peer.get(k)) is int and type(prior.get(k)) is int and peer[k] >= prior[k] for k in names):
        peer.update({name: round((peer[k] - prior[k]) * 1000 / passed) for k, name in names.items()})


def load(path):
    try:
        if path.stat().st_size <= 1048576:
            previous = json.loads(settings.read_text(path))
            if previous.get("version") == 2 and isinstance(previous.get("reports"), dict):
                _reports.update(previous["reports"])
    except (OSError, ValueError, TypeError, AttributeError):
        pass


def save(path, now):
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
            temp = f.name
            json.dump({"version": 2, "updated_at": now, "reports": _reports}, f)
        os.chmod(temp, 0o600)
        settings.put_in_place(temp, path)
    finally:
        if temp and os.path.exists(temp):
            os.unlink(temp)


def forget(ip):
    """A gateway left this address."""
    target = os.environ.get("WG_AGENT_ACK_FILE")
    with _REPORT_LOCK:
        if target:
            load(Path(target))
        if _reports.pop(ip, None) is not None and target:
            save(Path(target), int(time.time()))


def handle_ack(req):
    target = os.environ.get("WG_AGENT_ACK_FILE")
    secret = os.environ.get("WG_AGENT_REGISTRATION_KEY", "")
    error = {"status": "error", "message": "ack unavailable or invalid"}
    if not target or len(secret) < 32 or not isinstance(req, dict):
        return error
    try:
        token, ip = req.get("session_id"), req.get("gateway_ip")
        if not isinstance(token, str) or not 1 <= len(token) <= 128:
            return error
        session = _SESSIONS.get(token)
        now = int(time.time())
        if (not session or len(session) < 6 or session[0] != ip or session[2] <= now
                or not _session_identity_current(ip, session[1], session)):
            return error
        sig = req.get("signature")
        if not isinstance(sig, str) or not hmac.compare_digest(sig, sign_request(req, session_key(session_secret(token), token))):
            return error
        ts, nonce = req.get("timestamp"), req.get("nonce")
        if type(ts) is not int or abs(now - ts) > 60 or not isinstance(nonce, str) or len(nonce) != 32 or any(c not in "0123456789abcdef" for c in nonce):
            return error
        sync_ok = req.get("cmd") == "agent_sync_ack_v1" and req.get("state") == "sync_ok"
        peer_status = req.get("cmd") == "agent_peer_status_v1" and req.get("state") == "peer_status"
        if not (sync_ok or peer_status):
            return error
        if peer_status and "peers" not in req:
            return error
        supplied_peers = req.get("peers", [])
        if not isinstance(supplied_peers, list) or len(supplied_peers) > 256:
            return error
        peers, seen, observed_routes = [], set(), {}
        for item in supplied_peers:
            if not isinstance(item, dict) or not {"wg_ip", "handshake"} <= set(item) or set(item) - {"wg_ip", "handshake", "rx_bytes", "tx_bytes", "allowed_ips"}:
                return error
            address = ipaddress.ip_address(item["wg_ip"])
            handshake = item["handshake"]
            if (not isinstance(address, ipaddress.IPv4Address) or address not in WG_NETWORK
                    or address in (WG_NETWORK.network_address, WG_NETWORK.broadcast_address)
                    or str(address) != item["wg_ip"] or str(address) == ip
                    or type(handshake) is not int or handshake < 0 or handshake > now + 60
                    or str(address) in seen):
                return error
            seen.add(str(address))
            peer = {"wg_ip": str(address), "handshake": handshake}
            endpoints = req.get("endpoints")
            if isinstance(endpoints, dict) and isinstance(endpoints.get(str(address)), str):
                peer["endpoint"] = endpoints[str(address)][:128]
            if "rx_bytes" in item or "tx_bytes" in item:
                rx, tx = item.get("rx_bytes"), item.get("tx_bytes")
                if type(rx) is not int or type(tx) is not int or not (0 <= rx < 2**64 and 0 <= tx < 2**64):
                    return error
                peer.update(rx_bytes=rx, tx_bytes=tx)
            if "allowed_ips" in item:
                observed_routes[str(address)] = canonical_routes(item["allowed_ips"])
            peers.append(peer)
        measured = req.get("measured")
        if measured is not None and (type(measured) is not int or not 0 <= measured < 2**53):  # From version 115: when the counters were read, in milliseconds of that machine.
            return error
        observation = req.get("endpoint_observation_v1")
        if observation is not None and not peer_status:
            return error
        problems = req.get("problems")
        if problems is not None:  # From version 94: what this agent could not set, and why.
            if not isinstance(problems, dict) or len(problems) > 256 or not all(isinstance(v, str) and len(v) <= 300 and v.isprintable() for v in problems.values()):
                return error
            problems = {str(ipaddress.IPv4Address(k)): v for k, v in problems.items()}
        udp = req.get("udp")
        if udp is not None:  # From version 106: the UDP port of that machine.
            if (not isinstance(udp, dict) or set(udp) != {"port", "order", "problem"} or type(udp["port"]) is not int or not 0 <= udp["port"] <= 65535
                    or not all(isinstance(udp[k], str) and len(udp[k]) <= 300 and udp[k].isprintable() for k in ("order", "problem"))):
                return error
        address = req.get("address")
        if address is not None:  # From version 107: what became of a new VPN address of that machine.
            if not isinstance(address, dict) or set(address) != {"order", "problem"} or not all(isinstance(v, str) and len(v) <= 300 and v.isprintable() for v in address.values()):
                return error
        wake = req.get("wake")
        if wake is not None:  # From version 113: what became of a computer that was to be switched on.
            if not isinstance(wake, dict) or set(wake) != {"order", "problem"} or not all(isinstance(v, str) and len(v) <= 300 and v.isprintable() for v in wake.values()):
                return error
        woken = req.get("woken")
        if woken is not None and (not isinstance(woken, list) or len(woken) > 20 or not all(isinstance(w, dict) and set(w) == {"order", "problem"} and all(isinstance(v, str) and len(v) <= 300 and v.isprintable() for v in w.values()) for w in woken)):
            return error
        manual = req.get("manual")
        if manual is not None:
            manual = manual_routes(manual)
        _claim_nonce("ack:" + token + ":" + nonce, now)
        path = Path(target)
        with _REPORT_LOCK:
            load(path)
            old = _reports.get(ip, {})
            if not isinstance(old, dict):
                old = {}
            record = dict(old)
            if sync_ok:
                record["last_sync_ok"] = now
            if peer_status or "peers" in req:
                if observation is not None:
                    from modules.endpoint_discovery import observe
                    record["endpoint_evidence"] = observe(observation, peers, old.get("endpoint_evidence") or {}, ts, now)
                    record["reporter_key"] = session[1]
                previous = {p.get("wg_ip"): p for p in old.get("peers", [])
                            if isinstance(p, dict)} if isinstance(old.get("peers"), list) else {}
                consecutive = (type(old.get("peer_reported_at")) is int
                               and 0 <= now - old["peer_reported_at"] <= 45)
                for peer in peers:
                    prior = previous.get(peer["wg_ip"], {})
                    last = prior.get("last_activity_at") if consecutive else None
                    if type(last) is not int or not 0 < last <= now:
                        last = None
                    counters = ("rx_bytes", "tx_bytes")
                    if consecutive and all(type(peer.get(k)) is int and type(prior.get(k)) is int for k in counters):
                        if any(peer[k] < prior[k] for k in counters):
                            last = None  # Interface or peer counter reset.
                        elif any(peer[k] > prior[k] for k in counters):
                            last = now
                    else:
                        last = None  # Establish a new baseline.
                    peer["last_activity_at"] = last
                    speeds(peer, prior if consecutive else {}, (measured or 0) - (old.get("measured") or 0) if measured and old.get("measured") else None)
                record["endpoints"] = {p["wg_ip"]: p.pop("endpoint") for p in peers if "endpoint" in p}
                record.update(measured=measured, peer_reported_at=now, peers=peers, problems=problems or {}, relay=req.get("relay") is True, udp=udp, address=address, wake=wake, woken=woken or [], manual=manual or [])
                if "address" not in req:
                    del record["address"]  # Not said, which is something else than None: the address is not set there.
                # Agents that do not report AllowedIPs leave the remembered values alone.
                if observed_routes or (not peers and old.get("routes")):
                    record["routes"] = remember_routes(old.get("routes"), observed_routes, now)
            record["updated_at"] = now
            _reports[ip] = record
            save(path, now)
        if peer_status and address and address["problem"]:
            try:
                import gateway_address
                gateway_address.refused(ip, session[1], address)
            except Exception as exc:  # The next report says it again.
                print("ADDRESS ERROR", type(exc).__name__, flush=True)
        if peer_status:
            traffic.reported(ip, peers)
            try:
                agent_password.heard(session[1], req)
                agent_backup.heard(session[1], req.get("restored"))
            except Exception as exc:  # The next report says it again.
                print("PASSWORD ERROR", type(exc).__name__, flush=True)
            try:
                applied.watch(ip, old, record, now)
            except Exception as exc:  # A line in the log must never stop the reports.
                print("APPLIED ERROR", type(exc).__name__, flush=True)
        return {"status": "ok", **({"watched": True} if peer_status and traffic.somebody_looks() else {})}
    except (ValueError, TypeError, OSError, UnicodeError):
        return error
