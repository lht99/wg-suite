"""Opt-in authenticated peer subscriptions for Windows OPS4 agents.

No deletions; existing AllowedIPs and legacy gateway APIs remain unchanged.
"""

import hashlib
import hmac
import ipaddress
import base64
import json
import os
import secrets
import time
import threading
import sqlite3

import pairing_crypto
from version import sync_version
from modules.gateway_db import db
from wgenv import NETWORK as WG_NETWORK


def _controller_wg_ip():
    """The Controller's own address inside the VPN, so an agent can reach sync through the tunnel. '' if unknown."""
    try:
        import settings
        address = (settings.read('settings.json') or {}).get('address')
        return str(ipaddress.ip_interface(address).ip) if address else ''
    except Exception:
        return ''

_SEEN = {}
_SESSIONS = {}
_REPLAY_LOCK = threading.Lock()
MAX_PEERS = 128
SESSION_TTL = 3600


def _valid_key(value):
    if not isinstance(value, str):
        return False
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except (ValueError, base64.binascii.Error):
        return False


def canonical_request(request):
    body = {key: value for key, value in request.items() if key != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sign_request(request, key):
    return hmac.new(key.encode(), canonical_request(request), hashlib.sha256).hexdigest()


def session_key(master_key, session_id):
    return hmac.new(master_key.encode(), ("ops4-session:" + session_id).encode(), hashlib.sha256).hexdigest()


def session_secret(token):
    """The key the session channel is encrypted with: forward-secret (128) or, against an older agent, the long-term one."""
    session = _SESSIONS.get(token)
    return session[3] if session and len(session) > 3 else os.environ.get("WG_AGENT_REGISTRATION_KEY", "")


def registration_secret(token):
    """The long-term key the agent authenticated with. The session channel became forward-secret in 128, but an agent
    still wraps some inner payloads (its backup body) with this long-term key, so those are unwrapped with it, not the
    session secret. Falls back to the session secret for a session opened the old way (where the two were the same)."""
    session = _SESSIONS.get(token)
    return session[4] if session and len(session) > 4 else session_secret(token)


def _claim_nonce(key, now, error="replayed session request"):
    with _REPLAY_LOCK:
        for value, expiry in tuple(_SEEN.items()):
            if expiry < now:
                _SEEN.pop(value, None)
        if key in _SEEN:
            raise ValueError(error)
        _SEEN[key] = now + 120


def _session_identity_current(ip, key, session=None):
    """A session is valid only while its gateway row still has the same key."""
    if session is not None and len(session) < 6:
        return True  # Legacy test/agent sessions have no identity field; production sessions are six-tuples.
    try:
        con = db()
        try:
            table = con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gateways'").fetchone()
            if not table:
                return True  # Older restore databases predate the identity table; the next registration upgrades them.
            row = con.execute('SELECT public_key FROM gateways WHERE wg_ip=?', (ip,)).fetchone()
        finally:
            con.close()
        # Once the identity table exists, deletion or key replacement invalidates
        # the old session. Legacy databases without that table remain compatible.
        return bool(row and hmac.compare_digest(str(row[0]), str(key)))
    except sqlite3.Error:
        return False


def session_of(req, purpose):
    """The session key of a correctly signed, fresh request, or None."""
    token, gateway = req.get('session_id'), req.get('gateway_ip')
    session, now = _SESSIONS.get(token) if isinstance(token, str) else None, int(time.time())
    secret = session_secret(token) if session else ''
    if (len(secret) < 32 or not session or session[0] != gateway or session[2] <= now or
            not _session_identity_current(gateway, session[1], session)):
        return None
    signature, stamp, nonce = req.get('signature'), req.get('timestamp'), req.get('nonce')
    key = session_key(secret, token)
    if not isinstance(signature, str) or not hmac.compare_digest(signature, sign_request(req, key)):
        return None
    if type(stamp) is not int or abs(now - stamp) > 60 or not isinstance(nonce, str) or len(nonce) != 32:
        return None
    try:
        _claim_nonce(purpose + ':' + token + ':' + nonce, now)
    except ValueError:
        return None
    return key


def _authenticate(req):
    """Returns the key that signed this request."""
    import gateway_keys
    secret = os.environ.get("WG_AGENT_REGISTRATION_KEY", "")
    if len(secret) < 32:
        raise ValueError("registration disabled: missing 32-character server key")
    signature = req.get("signature")
    signed_with = next((s for s in gateway_keys.secrets_of(req.get("public_key")) if isinstance(signature, str)
                        and hmac.compare_digest(sign_request(req, s).encode(), signature.encode())), None)
    if signed_with is None:
        raise ValueError("invalid registration signature")
    now = int(time.time())
    ts = req.get("timestamp")
    nonce = req.get("nonce")
    if type(ts) is not int or abs(now - ts) > 60:
        raise ValueError("stale registration timestamp")
    if not isinstance(nonce, str) or len(nonce) != 32 or any(c not in "0123456789abcdef" for c in nonce):
        raise ValueError("invalid registration nonce")
    _claim_nonce(nonce, now, "replayed registration nonce")
    return signed_with


def _admin_gateway_role(cur, ip, key):
    if not cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_gateway_roles'").fetchone():
        return None
    row = cur.execute("SELECT role FROM admin_gateway_roles WHERE wg_ip=? AND public_key=?", (ip, key)).fetchone()
    if row and row[0] not in ("client", "gateway", "dual"):
        raise ValueError("invalid managed gateway role")
    return row[0] if row else None

def agent_register(req):
    """Verify a pre-provisioned node and add only exact-host peer subscriptions.

    Inventory is not authoritative for node identity or endpoint. Unknown nodes
    are ignored, existing assignments are preserved, and no routes are changed.
    """
    try:
        secret = _authenticate(req)
        role = req.get("role")
        if role not in ("client", "gateway", "dual"):
            raise ValueError("invalid registration role")
        own_address = ipaddress.IPv4Address(req.get("wg_ip"))
        if own_address not in WG_NETWORK:
            raise ValueError("node outside managed WireGuard subnet")
        own_ip = str(own_address)
        own_key = req.get("public_key")
        if not _valid_key(own_key):
            raise ValueError("invalid node identity")
        peers = req.get("peers")
        if not isinstance(peers, list) or len(peers) > MAX_PEERS:
            raise ValueError("invalid peer inventory")
        candidates = {}
        for peer in peers:
            if not isinstance(peer, dict):
                raise ValueError("invalid peer entry")
            key = peer.get("public_key")
            if not _valid_key(key):
                raise ValueError("invalid peer key")
            allowed = peer.get("allowed_ips")
            if not isinstance(allowed, str):
                continue
            try:
                network = ipaddress.ip_network(allowed, strict=True)
            except ValueError:
                continue
            if (network.version == 4 and network.prefixlen == 32 and
                    network.network_address in WG_NETWORK and str(network.network_address) != own_ip):
                if key in candidates and candidates[key] != str(network):
                    raise ValueError("duplicate peer identity")
                candidates[key] = str(network)

        con = db()
        try:
            cur = con.cursor()
            known = cur.execute("SELECT 1 FROM gateways WHERE wg_ip=?", (own_ip,)).fetchone()
            if not known:
                import gateway_address
                if gateway_address.arrived(own_ip, own_key):
                    for old, value in list(_SESSIONS.items()):
                        if value[1] == own_key:
                            _SESSIONS.pop(old, None)
            cur.execute("BEGIN IMMEDIATE")
            cur.execute("SELECT public_key FROM gateways WHERE wg_ip=?", (own_ip,))
            row = cur.fetchone()
            if row is None or row[0] != own_key:
                raise ValueError("node does not match pre-provisioned database identity")
            # Role changes are explicit, signed, and limited to the caller's row.
            role = _admin_gateway_role(cur, own_ip, own_key) or role
            cur.execute("UPDATE gateways SET role=?,updated=? WHERE wg_ip=?", (role, int(time.time()), own_ip))
            added = []
            skipped = []
            # Peer authorization is Controller-owned.
            # Agent inventory must not create gateway permissions.
            con.commit()
            token = secrets.token_urlsafe(32)  # Public session ID, NOT a bearer credential.
            expires = int(time.time()) + SESSION_TTL
            for old, value in list(_SESSIONS.items()):
                if value[2] <= time.time():
                    _SESSIONS.pop(old, None)
            # 128 forward secrecy: when the agent offers an ephemeral key (agent_register_v3), run a fresh x25519
            # exchange and key this session from the shared point instead of the long-term key, so a later leak of the
            # long-term key cannot decrypt this session's recorded traffic. A 127 agent sends no "eph" and keeps the
            # long-term key as the session secret. The reply's ephemeral is sealed with the long-term key (opened()
            # answers a registration with that key), so a man in the middle cannot swap it.
            session_secret_value, controller_eph = secret, None
            offered = req.get("eph")
            if isinstance(offered, str):
                try:
                    agent_eph = bytes.fromhex(offered)
                except ValueError:
                    raise ValueError("invalid ephemeral key")
                if len(agent_eph) != 32:
                    raise ValueError("invalid ephemeral key")
                eph_private, controller_eph = pairing_crypto.new_key()
                session_secret_value = pairing_crypto.session_dh(
                    eph_private, agent_eph, agent_eph, controller_eph, token, own_key)
            _SESSIONS[token] = (own_ip, own_key, expires, session_secret_value, secret, True)  # [4]: long-term key; [5] binds identity checks.
            import settings
            beta = own_ip in (settings.read('settings.json') or {}).get('beta_agents', [])
            result = {"status": "ok", "role": role, "gateway": own_ip, "added": added, "skipped": skipped,
                      "session_id": token, "session_expires": expires, "controller_version": sync_version(req.get('agent_version'), beta=beta), "update_channel": 'beta' if beta else 'stable', "enc": True,
                      "frame": True,  # 128: this Controller understands the binary length-framed envelope; a 127 reply omits it.
                      "controller_wg_ip": _controller_wg_ip()}
            if controller_eph is not None:
                result["eph"] = controller_eph.hex()  # 128: authenticated by the long-term seal around this reply.
            import gateway_keys
            has_own = secret == gateway_keys.own(own_key)
            if role in ("gateway", "dual"):
                gateway_keys.used(own_key, has_own)
            if req.get("want_own_key") is True and not has_own:
                sealed = gateway_keys.handed(own_key, req["nonce"])
                if sealed:
                    result["own_key"] = sealed
            return result
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()
    except (ValueError, TypeError) as exc:
        return {"status": "error", "message": str(exc)}



def sign_export_response_v2(signed_key, req, response, *, version=2):
    """Sign an export using the existing derived HMAC session key."""
    if not isinstance(response, dict):
        raise ValueError("invalid export response")

    if response.get("status") != "ok":
        return response

    if response.get("gateway") != req.get("gateway_ip"):
        raise ValueError("export gateway mismatch")

    if not isinstance(response.get("peers"), list):
        raise ValueError("invalid export peer list")

    nonce = req.get("nonce")
    timestamp = req.get("timestamp")

    if (
        not isinstance(nonce, str)
        or len(nonce) != 32
        or any(c not in "0123456789abcdef" for c in nonce)
    ):
        raise ValueError("invalid request nonce")

    if type(timestamp) is not int:
        raise ValueError("invalid request timestamp")

    payload = dict(response)
    payload["export_complete"] = True

    envelope = {
        "protocol": f"ops4-agent-export-response-v{version}",
        "request_nonce": nonce,
        "request_timestamp": timestamp,
        "response": payload,
    }

    # Existing API contract:
    # sign_request(request: dict, key: str) -> hex HMAC.
    mac = sign_request(envelope, signed_key)

    if not isinstance(mac, str) or len(mac) != 64:
        raise ValueError("invalid response signature")

    result = dict(payload)
    result["response_auth"] = {
        "version": version,
        "request_nonce": nonce,
        "request_timestamp": timestamp,
        "mac": mac,
    }

    return result


def agent_export(req):
    """Read-only peer export authenticated by a short-lived derived session key."""
    return _agent_export(req, "agent_export_v2", 2)


def agent_export_v3(req):
    """Opt-in export using an existing registration session."""
    return _agent_export(req, "agent_export_v3", 3)


def _agent_export(req, command, version):
    token = req.get("session_id")
    ip = req.get("gateway_ip")
    if not isinstance(token, str) or not isinstance(ip, str):
        return {"status": "error", "message": "missing session"}
    session = _SESSIONS.get(token)
    if (session is None or session[0] != ip or session[2] <= int(time.time()) or
            not _session_identity_current(ip, session[1], session)):
        _SESSIONS.pop(token, None)
        return {"status": "error", "message": "session expired or invalid"}
    try:
        secret = session_secret(token)
        if len(secret) < 32:
            raise ValueError("registration disabled")
        signed_key = session_key(secret, token)
        if (req.get("cmd") != command or
                not isinstance(req.get("signature"), str) or
                not hmac.compare_digest(req["signature"], sign_request(req, signed_key))):
            raise ValueError("invalid session signature")
        now = int(time.time())
        ts, nonce = req.get("timestamp"), req.get("nonce")
        if type(ts) is not int or abs(now - ts) > 60:
            raise ValueError("stale session request")
        if not isinstance(nonce, str) or len(nonce) != 32 or any(c not in "0123456789abcdef" for c in nonce):
            raise ValueError("invalid session nonce")
        replay_key = token + ":" + nonce
        _claim_nonce(replay_key, now)
    except (ValueError, TypeError) as exc:
        return {"status": "error", "message": str(exc)}
    return signed_list(ip, session[1], signed_key, req, version)


def signed_list(ip, public, signed_key, req, version):
    """The list of one gateway as an answer to this authenticated request."""
    from modules.gateway_manager import export_gateway
    try:
        con = db()
        try:
            managed_role = _admin_gateway_role(con.cursor(), ip, public)
        finally:
            con.close()
        if managed_role == "client":
            return {"status": "error", "message": "gateway role disabled"}
    except (sqlite3.Error, ValueError):
        return {"status": "error", "message": "gateway role unavailable"}
    # Read-only export: no role/peer mutations; session is bound to registered IP.
    # OPS4: session-signed response bound to request.
    made = time.time()  # Before reading: of two lists the agent keeps the later one.
    if version == 3:
        try:
            response = export_gateway(ip, read_only=True)
        except sqlite3.Error:
            return {"status": "error", "message": "export unavailable"}
    else:
        response = export_gateway(ip)
    from modules.agent_wait import export_version  # Lazy import: agent_wait imports this module at load time.
    current = export_version(response)
    known = req.get("known")
    if version == 3 and isinstance(known, str) and len(known) == 32 and known == current:
        # 128 version sync: the agent already holds exactly this list, so answer tiny and signed and let it reuse its
        # copy. A mismatch, or any older agent that sends no "known", still gets the full list below (the truth).
        # The live "watched" flag changes on its own (it is not part of the version), so carry it here too, or the
        # agent would stop ramping peer-status to its fast cadence whenever the list happens not to change.
        watched = False
        try:
            import traffic
            watched = bool(traffic.somebody_looks())
        except Exception as exc:
            print("WATCHED ERROR", type(exc).__name__, flush=True)
        return sign_unchanged_response(signed_key, req, ip, current, watched, version=version)
    try:
        from modules import applied
        applied.sent(ip, response)
    except Exception as exc:  # A line in the log must never stop the list.
        print("APPLIED ERROR", type(exc).__name__, flush=True)
    export = dict(response, made=made, version=current)  # 128: the agent echoes "version" next time to skip a resend.
    try:  # 128: tell the agent whether someone is on the live-speeds page, so it ramps peer-status to its fast
        import traffic  # cadence within one sync beat even when its own idle beat was slowed. Signed below, so it is authenticated.
        export["watched"] = bool(traffic.somebody_looks())
    except Exception as exc:
        print("WATCHED ERROR", type(exc).__name__, flush=True)
    return sign_export_response_v2(signed_key, req, export, version=version)


def sign_unchanged_response(signed_key, req, gateway, current, watched, *, version=3):
    """128 version sync: a tiny signed 'your list is unchanged' answer. Same MAC scheme and session key as the full
    export, so the agent authenticates it the same way, but it carries no peer list — only the version it confirms
    and the live "watched" flag (which is not part of the version, yet the agent must keep acting on it)."""
    nonce, timestamp = req.get("nonce"), req.get("timestamp")
    payload = {"status": "ok", "gateway": gateway, "unchanged": True, "version": current, "watched": bool(watched)}
    envelope = {
        "protocol": f"ops4-agent-export-response-v{version}",
        "request_nonce": nonce,
        "request_timestamp": timestamp,
        "response": payload,
    }
    mac = sign_request(envelope, signed_key)
    result = dict(payload)
    result["response_auth"] = {"version": version, "request_nonce": nonce, "request_timestamp": timestamp, "mac": mac}
    return result
