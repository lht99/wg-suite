"""Private, token-authenticated HTTP API for Controller peer permissions."""
import base64
import csv
import binascii
from contextlib import contextmanager
import hashlib
import hmac
import io
from http.server import BaseHTTPRequestHandler
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import time
import traceback
from link_presence import Presence
from flow import LINK_WINDOW
import version
from wgenv import NETWORK
from modules.applied import expected
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 4096


class Problem(Exception):
    def __init__(self, status, message, what=""):
        self.status, self.message, self.what = status, message, what  # `what`: words for the log.


def valid_ip(value):
    try:
        if not isinstance(value, str):
            raise ValueError
        ip = ipaddress.IPv4Address(value)
        if ip not in NETWORK or ip in (NETWORK.network_address, NETWORK.broadcast_address):
            raise ValueError
        return str(ip)
    except (ValueError, TypeError, ipaddress.AddressValueError):
        raise Problem(400, "Invalid managed peer IP") from None


def valid_allowed_ips(value, peer):
    """Return canonical IPv4 AllowedIPs while always retaining the peer /32."""
    if not isinstance(value, str) or len(value) > 1024 or not value.isascii():
        raise Problem(400, "AllowedIPs must be an ASCII comma-separated CIDR list")
    parts = [part.strip() for part in value.split(",") if part.strip()]
    if len(parts) > 32:
        raise Problem(400, "AllowedIPs may contain at most 32 CIDRs")
    networks = []
    for part in parts:
        try:
            network = ipaddress.ip_network(part, strict=True)
        except ValueError:
            raise Problem(400, "Invalid AllowedIPs CIDR: " + part[:80]) from None
        if network.version != 4:
            raise Problem(400, "Only IPv4 AllowedIPs are supported")
        canonical = str(network)
        if canonical not in networks:
            networks.append(canonical)
    host = peer + "/32"
    if host not in networks:
        networks.insert(0, host)
    if len(networks) > 32:
        raise Problem(400, "AllowedIPs may contain at most 32 CIDRs")
    return ",".join(networks)


def reported_routes(record):
    """AllowedIPs a gateway last reported per peer, as remembered by the Controller."""
    rows = record.get("routes")
    result = {}
    for ip, row in list(rows.items())[:256] if isinstance(rows, dict) else []:
        try:
            if not isinstance(row, dict) or not isinstance(row["allowed_ips"], str) or len(row["allowed_ips"]) > 1024:
                continue
            networks = sorted({str(ipaddress.ip_network(p, strict=True)) for p in row["allowed_ips"].split(",")})
            stamps = {k: row.get(k) if type(row.get(k)) is int else None for k in ("seen_at", "changed_at")}
            result[valid_ip(ip)] = {"allowed_ips": ",".join(networks), "present": row.get("present") is True, **stamps}
        except (Problem, KeyError, ValueError):
            continue
    return result


WORDS = {"label": "Đặt tên", "stage": "Thêm bản ghi chờ", "edit_pending": "Sửa bản ghi chờ", "delete_pending": "Xóa bản ghi chờ", "grant": "Cấp quyền", "revoke": "Thu hồi quyền", "switch": "Chuyển gateway",
         "revoke_all": "Thu hồi mọi quyền", "gateway_role": "Đổi vai trò gateway", "allowed_ips": "Đổi AllowedIPs", "agent_approved": "Duyệt máy", "agent_rejected": "Từ chối máy", "peer_issued": "Tạo thiết bị",
         "peer_deleted": "Xóa thiết bị", "peer_config_opened": "Mở QR / config", "peer_changed": "Sửa thiết bị", "peer_paused": "Tạm khóa thiết bị", "peer_resumed": "Mở khóa thiết bị", "peer_share_revoked": "Thu hồi link chia sẻ",
         "peer_shared": "Tạo link chia sẻ", "peer_share_opened": "Link chia sẻ được mở", "interface_port": "Đổi port WireGuard", "gateway_port": "Yêu cầu gateway đổi port UDP", "gateway_address": "Yêu cầu gateway đổi IP", "interface_restarted": "Khởi động lại interface", "release_downloaded": "Tải bản mới",
         "release_uploaded": "Nhận file bản mới", "default_gateway": "Đặt gateway mặc định", "backup_made": "Tạo bản sao lưu", "replace_key": "Đổi key của máy"}
TOLD = {"label": "tên", "gateway": "gateway", "port": "port", "version": "bản", "role": "vai trò", "wg_ip": "IP", "source": "từ", "allowed_ips": "AllowedIPs"}


def in_words(operation, target, before, after):
    """One line for the log and the journal. Only fields that are no secret."""
    if operation == "vps_move":
        return "Chuyển VPS: " + str(after.get("text"))
    if isinstance(after, dict) and after.get("text"):
        return str(after["text"])
    def said(value):
        if isinstance(value, dict):
            return ", ".join("%s %s" % (word, value[k]) for k, word in TOLD.items() if isinstance(value.get(k), (str, int)) and value[k] != "" and value[k] != target)
        return "“%s”" % value if isinstance(value, str) and value else ""
    was, now = said(before), said(after)
    return "%s: %s" % (WORDS.get(operation, operation), " · ".join(filter(None, [target, "%s → %s" % (was, now) if was and now and was != now else now or was])))


def route_state(configured, updated, reported, problem, now, peer="", manual=()):
    """What an agent uses for one peer beside what was saved: match, manual, waiting, different, absent, old or unknown.
    `manual` are the networks that were set on the machine of the agent; it keeps those."""
    saved, configured = configured, expected(configured, peer, manual)
    if not reported:
        state = "unknown"
    elif not reported["seen_at"] or now - reported["seen_at"] > 30:
        state = "old"
    elif reported["present"] and same_routes(configured, reported["allowed_ips"]) and not problem:
        state = "match" if saved == configured else "manual"
    elif reported["present"] and same_routes(configured, reported["allowed_ips"]):
        state = "problem"  # WireGuard has it, but this machine cannot send there.
    elif type(updated) is int and 0 <= now - updated <= 60 and not problem:
        state = "waiting"
    else:
        state = "different" if reported["present"] else "absent"
    return {"state": state, "configured": saved, "manual": [m for m in manual if peer in (m["peer"], m["wanted"])], "using": reported["allowed_ips"] if reported else None,
            "present": bool(reported and reported["present"]), "seen_at": reported["seen_at"] if reported else None, "problem": problem or ""}


def same_routes(left, right):
    return set(left.split(",")) == set(right.split(","))


def revision(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def require_revision(expected, rev, message):
    """Reject a stale If-Match value without leaking timing information."""
    if not hmac.compare_digest(expected.encode(), ('"' + rev + '"').encode()):
        raise Problem(412, message)


def seen_from(endpoint):
    """Where WireGuard on this VPS sees a machine: its address after NAT, or None before the first contact."""
    host, _, port = str(endpoint or "").rpartition(":")
    try:
        ip, port = ipaddress.ip_address(host.strip("[]")), int(port)
    except ValueError:
        return None
    return {"ip": str(ip), "port": port, "public": ip.is_global}


def failure(store, what, why):
    """A change that was refused: in the log and in the journal."""
    text = "LỖI: không lưu được %s: %s" % (what, why)
    try:
        with store.writing() as con:
            Store.audit(con, "web_action", "-", {}, {"text": text})
    except (sqlite3.Error, OSError):
        print(text, flush=True)


class Store:
    def __init__(self, db):
        self.path = Path(db).resolve()
        self.presence = Presence()

    def connect(self, write=False):
        mode = "rw" if write else "ro"
        con = sqlite3.connect(self.path.as_uri() + "?mode=" + mode, uri=True, timeout=5)
        con.row_factory = sqlite3.Row
        return con

    @contextmanager
    def reading(self):
        """One read-only snapshot, always closed."""
        con = self.connect()
        try:
            con.execute("BEGIN")
            yield con
        finally:
            con.close()

    @contextmanager
    def writing(self):
        """One immediate transaction: commit on success, roll back on any error."""
        con = self.connect(write=True)
        try:
            con.execute("BEGIN IMMEDIATE")
            yield con
            con.commit()
        except BaseException:
            con.rollback()
            raise
        finally:
            con.close()

    @staticmethod
    def active_gateway_ips(con):
        return [r[0] for r in con.execute("""SELECT DISTINCT g.wg_ip FROM gateways g
            JOIN wg_peer_registry r ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key
            WHERE r.active=1 AND g.role IN ('gateway','dual') ORDER BY g.wg_ip""")]

    @staticmethod
    def has_table(con, name):
        return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None

    @staticmethod
    def audit(con, operation, target, before, after):
        con.execute("CREATE TABLE IF NOT EXISTS admin_api_audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, operation TEXT NOT NULL, target TEXT NOT NULL, before_json TEXT NOT NULL, after_json TEXT NOT NULL)")
        con.execute("INSERT INTO admin_api_audit(ts,operation,target,before_json,after_json) VALUES(?,?,?,?,?)",
                    (int(time.time()), operation, target, json.dumps(before), json.dumps(after)))
        if operation not in ("agent_apply", "vps_move", "allowed_ips", "grant", "revoke"):  # Those have their own line.
            print(version.now(), in_words(operation, target, before, after), flush=True)

    @staticmethod
    def identity(con, ip, gateway=False):
        row = con.execute("""SELECT g.public_key,g.role FROM gateways g
            JOIN wg_peer_registry r ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key
            WHERE g.wg_ip=? AND r.active=1""", (ip,)).fetchone()
        if not row or (gateway and row["role"] not in ("gateway", "dual")):
            raise Problem(404, "Active gateway not found" if gateway else "Active peer not found")
        return row["public_key"], row["role"]

    def peers(self):
        with self.reading() as con:
            from settings import read as read_settings
            beta_agents = set((read_settings('settings.json') or {}).get('beta_agents', []))
            versions = {item['wg_ip']: item.get('agent_version') for item in self.sync_status().get('gateways', [])}
            labels = {(r[0], r[1]): r[2] for r in con.execute("SELECT wg_ip,public_key,label FROM admin_api_labels")} if self.has_table(con, "admin_api_labels") else {}
            rows = con.execute("""SELECT r.wg_ip,r.active,g.role,r.public_key FROM wg_peer_registry r
                LEFT JOIN gateways g ON g.wg_ip=r.wg_ip AND g.public_key=r.public_key ORDER BY r.wg_ip""").fetchall()
            result = [{"wg_ip": r["wg_ip"], "active": bool(r["active"]), "role": r["role"] or "unknown",
                       "public_key": r["public_key"], "label": labels.get((r["wg_ip"], r["public_key"]), ""),
                       "agent_version": versions.get(r["wg_ip"]),
                       "update_channel": "beta" if r["wg_ip"] in beta_agents else "stable"} for r in rows]
            if self.has_table(con, "admin_api_pending"):
                by_ip = {}
                for item in result:
                    by_ip.setdefault(item["wg_ip"], []).append(item)
                for r in con.execute("SELECT wg_ip,public_key,label FROM admin_api_pending"):
                    known = by_ip.get(r["wg_ip"])
                    if known:
                        if (labels.get((r["wg_ip"], r["public_key"])) is None
                                and any(item["public_key"] == r["public_key"] for item in known)):
                            for item in known:
                                item["label"] = r["label"]
                    else:
                        result.append({"wg_ip": r["wg_ip"], "active": False, "role": "pending", "public_key": r["public_key"], "label": r["label"]})
            return result

    def gateway_admin_state(self, con, ip):
        ip = valid_ip(ip)
        row = con.execute("""SELECT g.public_key,g.role,COALESCE(r.active,0) AS active
            FROM gateways g LEFT JOIN wg_peer_registry r
            ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key WHERE g.wg_ip=?""", (ip,)).fetchone()
        if not row or row["role"] not in ("client", "gateway", "dual"):
            raise Problem(404, "Peer identity not found")
        links = [list(r) for r in con.execute("""SELECT client_ip,enabled FROM gateway_peers
            WHERE gateway_ip=? ORDER BY client_ip""", (ip,))]
        managed = self.has_table(con, "admin_gateway_roles") and con.execute(
            "SELECT 1 FROM admin_gateway_roles WHERE wg_ip=? AND public_key=?", (ip, row["public_key"])).fetchone() is not None
        state = {"wg_ip": ip, "role": row["role"], "active": bool(row["active"]),
                 "outgoing_count": len(links), "managed": managed}
        return state, revision([state, row["public_key"], links]), row["public_key"]

    def gateway_admin_list(self):
        with self.reading() as con:
            ips = [r[0] for r in con.execute("""SELECT wg_ip FROM gateways
                WHERE role IN ('client','gateway','dual') ORDER BY wg_ip""")]
            return [self.gateway_admin_state(con, ip)[0] for ip in ips]

    def gateway_admin_get(self, ip):
        with self.reading() as con:
            state, rev, _ = self.gateway_admin_state(con, ip)
            return state, rev

    def gateway_admin_role(self, ip, role, expected):
        if os.environ.get("ADMIN_GATEWAY_ROLES_ENABLED") != "1":
            raise Problem(403, "Gateway role management is disabled")
        if role not in ("client", "gateway", "dual"):
            raise Problem(400, "Invalid role")
        if not expected:
            raise Problem(428, "If-Match required")
        with self.writing() as con:
            before, rev, key = self.gateway_admin_state(con, ip)
            require_revision(expected, rev, "Gateway revision changed")
            if not before["active"] and role != "client":
                raise Problem(409, "Activate peer identity first")
            prior_links = [dict(r) for r in con.execute("SELECT * FROM gateway_peers WHERE gateway_ip=?",
                                                        (before["wg_ip"],))]
            con.execute("""CREATE TABLE IF NOT EXISTS admin_gateway_roles
                (wg_ip TEXT PRIMARY KEY, public_key TEXT NOT NULL, role TEXT NOT NULL)""")
            con.execute("""INSERT INTO admin_gateway_roles VALUES(?,?,?)
                ON CONFLICT(wg_ip) DO UPDATE SET public_key=excluded.public_key,role=excluded.role""",
                        (before["wg_ip"], key, role))
            # Crossing the client boundary must never reactivate historical grants.
            if role == "client" or before["role"] == "client":
                con.execute("DELETE FROM gateway_peers WHERE gateway_ip=?", (before["wg_ip"],))
            con.execute("UPDATE gateways SET role=? WHERE wg_ip=? AND public_key=?",
                        (role, before["wg_ip"], key))
            after, new_rev, _ = self.gateway_admin_state(con, ip)
            self.audit(con, "gateway_role", before["wg_ip"], {**before, "outgoing_links": prior_links}, after)
            return after, new_rev

    def stage_peer(self, ip, key, label):
        ip = valid_ip(ip)
        self.validate_public_key(key)
        self.validate_label(label)
        with self.writing() as con:
            con.execute("CREATE TABLE IF NOT EXISTS admin_api_pending (wg_ip TEXT PRIMARY KEY, public_key TEXT UNIQUE NOT NULL, label TEXT NOT NULL)")
            for table in ("gateways", "wg_peer_registry", "admin_api_pending"):
                if con.execute(f"SELECT 1 FROM {table} WHERE wg_ip=? OR public_key=?", (ip, key)).fetchone():
                    raise Problem(409, "Peer IP or key already exists")
            con.execute("INSERT INTO admin_api_pending VALUES(?,?,?)", (ip, key, label))
            result = {"wg_ip": ip, "role": "pending", "active": False, "label": label}
            self.audit(con, "stage", ip, None, result)
            return result

    @staticmethod
    def validate_public_key(key):
        try:
            raw = base64.b64decode(key, validate=True)
            if len(raw) != 32 or base64.b64encode(raw).decode() != key:
                raise ValueError
        except (ValueError, TypeError):
            raise Problem(400, "Invalid WireGuard public key") from None

    def edit_pending(self, peer, ip, key, label, expected):
        peer, ip = valid_ip(peer), valid_ip(ip)
        self.validate_public_key(key)
        self.validate_label(label)
        if not expected:
            raise Problem(428, "If-Match required")
        with self.writing() as con:
            old_key, role, old_label = self.peer_identity(con, peer)
            if role != "pending":
                raise Problem(409, "Only pending peer identities may be edited")
            require_revision(expected, revision([peer, old_key, old_label]), "Peer revision changed")
            for table in ("gateways", "wg_peer_registry"):
                if con.execute(f"SELECT 1 FROM {table} WHERE wg_ip=? OR public_key=?", (ip, key)).fetchone():
                    raise Problem(409, "Peer IP or key already exists")
            if con.execute("SELECT 1 FROM admin_api_pending WHERE wg_ip<>? AND (wg_ip=? OR public_key=?)",
                           (peer, ip, key)).fetchone():
                raise Problem(409, "Peer IP or key already exists")
            con.execute("UPDATE admin_api_pending SET wg_ip=?,public_key=?,label=? WHERE wg_ip=?", (ip, key, label, peer))
            result = {"wg_ip": ip, "role": "pending", "active": False, "label": label}
            self.audit(con, "edit_pending", peer, {"wg_ip": peer, "label": old_label},
                       {"wg_ip": ip, "label": label})
            return result

    @staticmethod
    def validate_label(label):
        if not isinstance(label, str) or len(label) > 80 or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in label):
            raise Problem(400, "Invalid label")

    def peer_identity(self, con, peer):
        if self.has_table(con, "admin_api_pending"):
            pending = con.execute("SELECT public_key,label FROM admin_api_pending WHERE wg_ip=?", (peer,)).fetchone()
            if pending and not con.execute("SELECT 1 FROM wg_peer_registry WHERE wg_ip=?", (peer,)).fetchone():
                return pending[0], "pending", pending[1]
        key, role = self.identity(con, peer)
        row = con.execute("SELECT label FROM admin_api_labels WHERE wg_ip=? AND public_key=?", (peer, key)).fetchone() if self.has_table(con, "admin_api_labels") else None
        if not row and self.has_table(con, "admin_api_pending"):
            row = con.execute("SELECT label FROM admin_api_pending WHERE wg_ip=? AND public_key=?", (peer, key)).fetchone()
        return key, role, row[0] if row else ""

    def link_state(self, con, gateway, peer):
        gkey, _ = self.identity(con, gateway, gateway=True)
        pkey, role = self.identity(con, peer)
        if gateway == peer:
            raise Problem(400, "Self links are not supported")
        row = con.execute("SELECT enabled,allowed_ips FROM gateway_peers WHERE gateway_ip=? AND client_ip=?", (gateway, peer)).fetchone()
        denied = con.execute("SELECT 1 FROM gateway_peer_denials WHERE gateway_ip=? AND peer_public_key=?", (gateway, pkey)).fetchone() is not None
        allowed_ips = valid_allowed_ips(row[1], peer) if row and row[1] else peer + "/32"
        state = {"gateway": gateway, "peer": peer, "enabled": bool(row and row[0]), "denied": denied,
                 "allowed_ips": allowed_ips,
                 "effective": bool(row and row[0] and not denied)}
        # Bind the revision to both identities without exposing their keys.
        return state, revision([state, gkey, pkey]), pkey, role

    def get_link(self, gateway, peer):
        with self.reading() as con:
            state, rev, _, _ = self.link_state(con, valid_ip(gateway), valid_ip(peer))
            return state, rev

    def preview_link(self, gateway, peer, enabled):
        gateway, peer = valid_ip(gateway), valid_ip(peer)
        with self.reading() as con:
            before, rev, _, role = self.link_state(con, gateway, peer)
            if not enabled and role in ("gateway", "dual"):
                raise Problem(409, "Gateway peer revocation requires local administration")
            after = {**before, "enabled": enabled, "denied": not enabled, "effective": enabled}
            return {"operation": "grant" if enabled else "revoke", "before": before,
                    "after": after, "changed": before != after}, rev

    def gateway_peers(self, gateway):
        gateway = valid_ip(gateway)
        with self.reading() as con:
            self.identity(con, gateway, gateway=True)
            rows = con.execute("""SELECT gp.client_ip,gp.enabled,r.active,
                gp.allowed_ips, EXISTS(SELECT 1 FROM gateway_peer_denials d WHERE d.gateway_ip=gp.gateway_ip
                    AND d.peer_public_key=g.public_key) AS denied
                FROM gateway_peers gp LEFT JOIN gateways g ON g.wg_ip=gp.client_ip
                LEFT JOIN wg_peer_registry r ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key
                WHERE gp.gateway_ip=? ORDER BY gp.client_ip""", (gateway,)).fetchall()
            return [{"peer": r[0], "enabled": bool(r[1]), "active": bool(r[2]),
                     "allowed_ips": valid_allowed_ips(r[3], r[0]) if r[3] else r[0] + "/32",
                     "denied": bool(r[4]),
                     "effective": bool(r[1] and r[2] and not r[4] and r[0] != gateway)} for r in rows]

    def overview(self):
        """Read a consistent snapshot of desired permissions, not live handshakes."""
        with self.reading() as con:
            counts = con.execute("SELECT COUNT(*),COALESCE(SUM(CASE WHEN active=1 THEN 1 ELSE 0 END),0) FROM wg_peer_registry").fetchone()
            rows = con.execute("""SELECT g.wg_ip, COUNT(DISTINCT CASE WHEN r.active=1 AND gp.enabled=1
                AND gp.client_ip<>g.wg_ip AND NOT EXISTS (SELECT 1 FROM gateway_peer_denials d
                  WHERE d.gateway_ip=g.wg_ip AND d.peer_public_key=p.public_key)
                THEN gp.client_ip END) AS effective
                FROM gateways g JOIN wg_peer_registry gr ON gr.wg_ip=g.wg_ip AND gr.public_key=g.public_key AND gr.active=1
                LEFT JOIN gateway_peers gp ON gp.gateway_ip=g.wg_ip
                LEFT JOIN gateways p ON p.wg_ip=gp.client_ip
                LEFT JOIN wg_peer_registry r ON r.wg_ip=p.wg_ip AND r.public_key=p.public_key
                WHERE g.role IN ('gateway','dual') GROUP BY g.wg_ip ORDER BY g.wg_ip""").fetchall()
            authorized = con.execute("""SELECT COUNT(DISTINCT gp.client_ip) FROM gateway_peers gp
                JOIN gateways g ON g.wg_ip=gp.gateway_ip AND g.role IN ('gateway','dual')
                JOIN wg_peer_registry gr ON gr.wg_ip=g.wg_ip AND gr.public_key=g.public_key AND gr.active=1
                JOIN gateways p ON p.wg_ip=gp.client_ip
                JOIN wg_peer_registry r ON r.wg_ip=p.wg_ip AND r.public_key=p.public_key AND r.active=1
                WHERE gp.enabled=1 AND gp.client_ip<>gp.gateway_ip AND NOT EXISTS
                  (SELECT 1 FROM gateway_peer_denials d WHERE d.gateway_ip=gp.gateway_ip
                   AND d.peer_public_key=p.public_key)""").fetchone()[0]
            return {"database": "ok", "registered_peers": counts[0], "active_peers": counts[1],
                    "authorized_peers": authorized,
                    "gateways": [{"wg_ip": r[0], "effective_peers": r[1]} for r in rows],
                    "observed_at": int(time.time())}

    def permission_matrix(self):
        """Desired permissions for active identities from one read snapshot."""
        with self.reading() as con:
            peers = con.execute("""SELECT r.wg_ip,g.role,r.last_seen FROM wg_peer_registry r
                JOIN gateways g ON g.wg_ip=r.wg_ip AND g.public_key=r.public_key
                WHERE r.active=1 ORDER BY r.wg_ip""").fetchall()
            links = con.execute("""SELECT gp.gateway_ip,gp.client_ip,gp.enabled,
                EXISTS(SELECT 1 FROM gateway_peer_denials d WHERE d.gateway_ip=gp.gateway_ip
                  AND d.peer_public_key=p.public_key) AS denied
                FROM gateway_peers gp JOIN gateways p ON p.wg_ip=gp.client_ip""").fetchall()
            states = {(r[0], r[1]): (bool(r[2]), bool(r[3])) for r in links}
            gateways = [r[0] for r in peers if r[1] in ("gateway", "dual")]
            cells = []
            for gateway in gateways:
                for peer in peers:
                    if gateway == peer[0]:
                        continue
                    enabled, denied = states.get((gateway, peer[0]), (False, False))
                    cells.append({"gateway": gateway, "peer": peer[0], "enabled": enabled,
                                  "denied": denied, "effective": enabled and not denied})
            return {"gateways": gateways, "peers": [{"wg_ip": r[0], "role": r[1], "registry_seen": r[2]} for r in peers],
                    "links": cells, "observed_at": int(time.time())}

    @staticmethod
    def ui_config():
        """Gateways whose agent rejects any AllowedIPs other than the peer /32."""
        gateways = []
        for value in os.environ.get("ADMIN_HOST_ONLY_GATEWAYS", "100.100.100.3").split(","):
            try:
                gateways.append(valid_ip(value.strip()))
            except Problem:
                continue
        return {"host_only_gateways": gateways}

    def sync_status(self):
        path = self.path.parent / "controller-sync-status.json"
        try:
            with path.open("rb") as f:
                raw = f.read(65537)
            if len(raw) > 65536:
                raise ValueError
            data = json.loads(raw)
            if data.get("version") != 1 or not isinstance(data.get("gateways"), list):
                raise ValueError
            def number(value):
                return value if type(value) is int and 0 <= value <= 9999999999 else None
            updated = number(data.get("updated_at"))
            if not updated:
                raise ValueError
            rows = []
            for row in data["gateways"][:256]:
                if not isinstance(row, dict):
                    continue
                try:
                    ip = valid_ip(row.get("wg_ip"))
                except Problem:
                    continue
                rows.append({"wg_ip": ip, **{k: number(row.get(k)) for k in (
                    "last_register_ok", "last_export_ok", "register_ok", "register_error",
                    "export_ok", "export_error", "export_error_streak")},
                    "agent_version": version.clean(row.get("agent_version"))})
            age = int(time.time()) - updated
            return {"available": True, "updated_at": updated, "stale": age < 0 or age > 120, "gateways": rows}
        except (OSError, ValueError, TypeError, AttributeError):
            return {"available": False, "gateways": []}

    def runtime_status(self):
        def read(name):
            try:
                directory = Path(os.environ.get("ADMIN_RUNTIME_DIR", str(self.path.parent))) if name == "wg-runtime-status.json" else self.path.parent
                limit = 1048576
                with (directory / name).open("rb") as f:
                    raw = f.read(limit + 1)
                if len(raw) > limit:
                    return {}
                data = json.loads(raw)
                versions = (1, 2) if name == "controller-agent-acks.json" else (1,)
                return data if isinstance(data, dict) and data.get("version") in versions else {}
            except (OSError, ValueError, TypeError):
                return {}
        def number(v):
            return v if type(v) is int and 0 <= v < 10**20 else None
        runtime, ack = read("wg-runtime-status.json"), read("controller-agent-acks.json")
        peers = []
        for row in runtime.get("peers", []) if isinstance(runtime.get("peers"), list) else []:
            if not isinstance(row, dict):
                continue
            try:
                ip = valid_ip(row.get("wg_ip"))
            except Problem:
                continue
            peers.append({"wg_ip": ip, "endpoint": str(row.get("endpoint", ""))[:128],
                          **{k: number(row.get(k)) for k in ("handshake", "rx_bytes", "tx_bytes", "last_activity_at")}})
        now = int(time.time())
        for peer in peers:
            traffic = self.presence.get("vps", number(runtime.get("updated_at")),
                                        peer["wg_ip"], 10, now)
            handshake = peer.get("handshake")
            handshake_recent = type(handshake) is int and handshake > 0 and 0 <= now - handshake <= 180
            peer["traffic_active"] = traffic
            peer["online"] = traffic
            peer["connected"] = traffic is True or handshake_recent
        reports = ack.get("reports", {})
        clean, gateway_peer_status, routes, problems, manual = {}, [], {}, {}, {}
        # Open the database only when there is a peer report to filter.
        observations = []
        if isinstance(reports, dict):
            for ip, record in reports.items():
                try:
                    gateway_ip = valid_ip(ip)
                except Problem:
                    continue
                if type(record) is int:
                    clean[gateway_ip] = number(record)
                    continue
                if not isinstance(record, dict):
                    continue
                updated = number(record.get("peer_reported_at"))
                clean[gateway_ip] = number(record.get("last_sync_ok"))
                routes[gateway_ip] = reported_routes(record)
                manual[gateway_ip] = record["manual"] if isinstance(record.get("manual"), list) else []
                said = record.get("problems")
                problems[gateway_ip] = {str(k): str(v)[:300] for k, v in said.items()} if isinstance(said, dict) else {}
                observed = record.get("peers", [])
                if not isinstance(observed, list) or len(observed) > 256:
                    continue
                observations.append((gateway_ip, updated, observed, record.get("endpoints") or {}))
        if observations:
            with self.reading() as con:
                for gateway_ip, updated, observed, endpoints in observations:
                    allowed = {r[0]: r[1] for r in con.execute("""SELECT gp.client_ip,g.role
                        FROM gateway_peers gp JOIN gateways g ON g.wg_ip=gp.client_ip
                        JOIN wg_peer_registry r ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key
                        WHERE gp.gateway_ip=? AND gp.enabled=1 AND r.active=1 AND g.role IN ('client','gateway','dual')
                        AND NOT EXISTS(SELECT 1 FROM gateway_peer_denials d
                          WHERE d.gateway_ip=gp.gateway_ip AND d.peer_public_key=g.public_key)""",
                        (gateway_ip,))}
                    online, seen, details = [], set(), []
                    now = int(time.time())
                    fresh = updated is not None and 0 <= now - updated <= 10
                    for item in observed:
                        if not isinstance(item, dict):
                            continue
                        try:
                            peer_ip = valid_ip(item.get("wg_ip"))
                        except Problem:
                            continue
                        handshake = number(item.get("handshake"))
                        if peer_ip not in allowed or peer_ip in seen:
                            continue
                        seen.add(peer_ip)
                        activity = number(item.get("last_activity_at"))
                        traffic = self.presence.get("gateway:" + gateway_ip, updated, peer_ip, 10, now) if fresh else None
                        handshake_recent = handshake is not None and handshake > 0 and 0 <= now - handshake <= 180
                        connected = traffic is True or handshake_recent
                        if connected and allowed[peer_ip] in ("client", "dual"):
                            online.append(peer_ip)
                        details.append({"wg_ip": peer_ip, "role": allowed[peer_ip],
                            "handshake": handshake, "last_activity_at": activity,
                            "endpoint": endpoints.get(peer_ip, "") if fresh and isinstance(endpoints, dict) else "",
                            "rx_bytes": number(item.get("rx_bytes")), "tx_bytes": number(item.get("tx_bytes")),
                            "online": connected if fresh else None, "traffic_active": traffic,
                            "reason": "unknown" if not fresh else
                                "bidirectional" if traffic is True else
                                "recent_handshake" if handshake_recent else "inactive"})
                    gateway_peer_status.append({"gateway_ip": gateway_ip,
                        "reported_at": updated, "online_count": len(online) if fresh and
                            all(p["online"] is not None for p in details) else None,
                        "online_peers": sorted(online), "peers": details})
        return {"runtime_updated_at": number(runtime.get("updated_at")), "peers": peers[:256],
                "ack_updated_at": number(ack.get("updated_at")), "reports": clean,
                "gateway_peer_status": gateway_peer_status, "reported_routes": routes, "problems": problems, "manual": manual}

    def health(self):
        """Return independent observation ages; missing data stays unknown."""
        from modules.agent_registration import _controller_wg_ip
        from modules.client_config import dns_reports
        from settings import read as read_settings
        from modules.peer_checks_api import link_proofs
        now = int(time.time())
        runtime, sync = self.runtime_status(), self.sync_status()
        def age(ts):
            return now - ts if type(ts) is int and 0 < ts <= now else None
        peers = {p["wg_ip"]: p for p in runtime["peers"]}
        exports = {p["wg_ip"]: p for p in sync.get("gateways", [])}
        peer_reports = {p["gateway_ip"]: p for p in runtime["gateway_peer_status"]}
        with self.reading() as con:
            gateway_ips = self.active_gateway_ips(con)
            nodes = con.execute("""SELECT g.wg_ip,g.role,g.public_key FROM gateways g
                JOIN wg_peer_registry r ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key
                WHERE r.active=1""").fetchall()
            roles = {ip: role for ip, role, _ in nodes}
            proofs = link_proofs(con, now, {key: ip for ip, _, key in nodes})
            identities = set(roles)
            clients = {ip for ip, role in roles.items() if role in ("client", "dual")}
            memberships = {ip: [] for ip in identities}
            configured = []
            for gateway, peer, allowed_ips, updated in con.execute("""SELECT gp.gateway_ip,gp.client_ip,gp.allowed_ips,gp.updated FROM gateway_peers gp
                JOIN gateways gw ON gw.wg_ip=gp.gateway_ip AND gw.role IN ('gateway','dual')
                JOIN wg_peer_registry gr ON gr.wg_ip=gw.wg_ip AND gr.public_key=gw.public_key AND gr.active=1
                JOIN gateways p ON p.wg_ip=gp.client_ip
                WHERE gp.enabled=1 AND gp.gateway_ip<>gp.client_ip AND NOT EXISTS
                (SELECT 1 FROM gateway_peer_denials d WHERE d.gateway_ip=gp.gateway_ip
                 AND d.peer_public_key=p.public_key)"""):
                if peer in memberships:
                    memberships[peer].append(gateway)
                    configured.append((gateway, peer, allowed_ips, updated))
        beta_agents = set((read_settings('settings.json') or {}).get('beta_agents', []))
        dns = dns_reports()
        gateways = []
        for ip in gateway_ips:
            report = peer_reports.get(ip, {})
            online_count = report.get("online_count")
            gateways.append({"wg_ip": ip,
                "handshake_age_seconds": age(peers.get(ip, {}).get("handshake")),
                "seen_from": (seen_from(peers.get(ip, {}).get("endpoint"))
                              if (age(runtime["runtime_updated_at"]) or 0) <= 10 and runtime["runtime_updated_at"]
                              and age(peers.get(ip, {}).get("handshake")) is not None
                              and age(peers[ip]["handshake"]) <= 180 else None),
                "agent_version": exports.get(ip, {}).get("agent_version"),
                "update_channel": "beta" if ip in beta_agents else "stable",
                "dns_active": dns.get(ip, {}).get("dns_active"),
                "dns_status": dns.get(ip, {}).get("dns_status"),
                "dns_reported_at": dns.get(ip, {}).get("reported_at"),
                "export_age_seconds": age(exports.get(ip, {}).get("last_export_ok")),
                "ack_age_seconds": age(runtime["reports"].get(ip)),
                "peer_report_age_seconds": age(report.get("reported_at")),
                "online_client_count": online_count,
                "online_clients": report.get("online_peers", []) if online_count is not None else [],
                "export_error_streak": exports.get(ip, {}).get("export_error_streak")})
        runtime_age = age(runtime["runtime_updated_at"])
        direct = (None if runtime_age is None or runtime_age > 10 or
                  (clients and not any(p.get("online") is not None for p in peers.values())) else
                  sorted(ip for ip, p in peers.items() if ip in clients and p.get("connected") is True))
        presence = {ip: {"state": "unknown", "gateways": sorted(memberships[ip])} for ip in identities}
        for item in presence.values():
            item["controller_state"] = None
            item["gateway_states"] = {}
        def public_endpoint(ip, peer):
            stamp = peer.get("handshake")
            if not stamp or not 0 <= now - stamp <= 180:
                return
            entry = presence[ip]
            if stamp < entry.get("public_handshake", 0):
                return
            at = seen_from(peer.get("endpoint"))
            entry["public_handshake"] = stamp
            entry["public_ip"] = at["ip"] if at and at["public"] else None

        from flow import link_state as resolve_link
        controller = _controller_wg_ip()
        evidence, rates, traffic_marks, observed = {}, {}, {}, set()
        def sample(peer, target, handshake, activity, rate, stamp, directions):
            pair = (peer, target)
            observed.add(pair)
            traffic_marks[pair] = directions
            marks = evidence.setdefault(pair, {})
            if type(handshake) is int and 0 < handshake <= stamp:
                marks["handshake"] = handshake
            if type(activity) is int and 0 < activity <= stamp:
                marks["traffic"] = activity
            if 0 <= now - stamp <= 10:
                rates[pair] = rate
        if runtime_age is not None and runtime_age <= LINK_WINDOW:
            for ip, p in peers.items():
                sample(ip, controller, p.get("handshake"), self.presence.activity_at("vps", ip),
                       self.presence.rate("vps", runtime["runtime_updated_at"], ip, 10, now),
                       runtime["runtime_updated_at"], self.presence.traffic_at("vps", ip))
                if runtime_age <= 10 and ip in presence:
                    public_endpoint(ip, p)
        active_gateways = set(gateway_ips)
        for report in runtime["gateway_peer_status"]:
            stamp = report["reported_at"]
            reported_age = age(stamp)
            gateway = report["gateway_ip"]
            if gateway not in active_gateways or reported_age is None or reported_age > LINK_WINDOW:
                continue
            for p in report["peers"]:
                ip = p["wg_ip"]
                if ip not in presence or gateway not in presence[ip]["gateways"]:
                    continue
                source = "gateway:" + gateway
                sample(ip, gateway, p.get("handshake"), self.presence.activity_at(source, ip),
                       self.presence.rate(source, stamp, ip, 10, now), stamp, self.presence.traffic_at(source, ip))
                if reported_age <= 10:
                    public_endpoint(ip, p)
        # A proof is bound to its authenticated source, target and original dispatch time.
        for (source, target), (at, ms, kind) in proofs.items():
            pair = (source, target)
            if target == controller or target in memberships.get(source, ()):
                marks = evidence.setdefault(pair, {})
                marks[kind] = at
                observed.add(pair)
            elif source in memberships.get(target, ()):
                pair = (target, source)
                evidence.setdefault(pair, {})[kind] = at
                observed.add(pair)
        for ip, item in presence.items():
            item["links"] = {}
            for target in [controller, *item["gateways"]]:
                pair = (ip, target)
                if pair not in observed:
                    continue
                link = resolve_link(now, evidence.get(pair, {}), *traffic_marks.get(pair, (None, None)))
                proof = proofs.get(pair)
                link["ping_ms"] = proof[1] if proof and proof[2] == "ping" else None
                item["links"][target] = link
                state = "online" if link["connected"] else "offline"
                if target == controller:
                    item["controller_state"] = state
                    item["controller_rate"] = rates.get(pair)
                    item["controller_traffic"] = link["traffic_active"]
                    item["controller_ping_ms"] = link["ping_ms"]
                else:
                    item["gateway_states"][target] = state
                    item.setdefault("gateway_rates", {})[target] = rates.get(pair)
                    item.setdefault("gateway_traffic", {})[target] = link["traffic_active"]
                    item.setdefault("gateway_ping_ms", {})[target] = link["ping_ms"]
            sources = [v["connected"] for v in item["links"].values()]
            item["state"] = "online" if any(sources) else "offline" if sources else "unknown"
        from modules.endpoint_discovery import catalog
        from modules.gateway_manager import saved
        endpoints = catalog(saved())
        for gateway, peer, _, _ in configured:
            if peer in presence:
                choice = endpoints.select(gateway, peer)
                stamp = choice.get("endpoint_seen_at")
                presence[peer].setdefault("endpoint_sources", {})[gateway] = {
                    "source": choice.get("endpoint_source", "relay"),
                    "age_seconds": max(0, now - stamp) if type(stamp) is int else None}
        mismatches = []
        for gateway, peer, allowed_ips, updated in configured:
            if peer in presence:
                presence[peer].setdefault("routes", {})[gateway] = route_state(allowed_ips or peer + "/32", updated, runtime["reported_routes"].get(gateway, {}).get(peer),
                                                                                 runtime["problems"].get(gateway, {}).get(peer), now, peer, runtime["manual"].get(gateway, []))
            reported_age = age(peer_reports.get(gateway, {}).get("reported_at"))
            actual = runtime["reported_routes"].get(gateway, {}).get(peer)
            # A gateway needs a sync and a report before a recent edit can show up.
            settling = type(updated) is int and 0 <= now - updated <= 60
            if reported_age is None or reported_age > 10 or not actual or not actual["present"] or settling:
                continue
            try:
                wanted = valid_allowed_ips(allowed_ips, peer) if allowed_ips else peer + "/32"
            except Problem:
                continue
            wanted = expected(wanted, peer, runtime["manual"].get(gateway))
            if not same_routes(wanted, actual["allowed_ips"]):
                mismatches.append({"gateway": gateway, "peer": peer, "configured": wanted, "reported": actual["allowed_ips"]})
        return {"observed_at": now, "runtime_age_seconds": runtime_age, "route_mismatches": mismatches,
                "controller_snapshot_age_seconds": age(sync.get("updated_at")), "gateways": gateways,
                "controller_online_clients": direct, "peer_presence": presence}

    def gateway_runtime(self):
        with self.reading() as con:
            gateways = set(self.active_gateway_ips(con))
        return {"observed_at": int(time.time()), "gateways": [
            g for g in self.runtime_status()["gateway_peer_status"] if g["gateway_ip"] in gateways]}

    def agent_connections(self):
        """Observed authenticated polls and reports, without session credentials."""
        now = int(time.time())
        sync, runtime = self.sync_status(), self.runtime_status()
        roles = {p["wg_ip"]: p["role"] for p in self.peers()}
        rows = {}
        def record(ip):
            return rows.setdefault(ip, {"wg_ip": ip, "role": roles.get(ip, "unknown"),
                "last_register_ok": None, "last_export_ok": None,
                "last_sync_ok": None, "last_peer_report": None, "export_error_streak": None, "agent_version": None})
        for item in sync.get("gateways", []):
            row = record(item["wg_ip"])
            row.update({k: item.get(k) for k in ("last_register_ok", "last_export_ok", "export_error_streak", "agent_version")})
        for ip, stamp in runtime["reports"].items():
            record(ip)["last_sync_ok"] = stamp
        for item in runtime["gateway_peer_status"]:
            record(item["gateway_ip"])["last_peer_report"] = item["reported_at"]
        for row in rows.values():
            stamps = [row[k] for k in ("last_register_ok", "last_export_ok", "last_sync_ok", "last_peer_report")
                      if type(row[k]) is int and 0 < row[k] <= now]
            row["last_observed"] = max(stamps) if stamps else None
            row["state"] = ("unknown" if not stamps else
                            "recent" if now - max(stamps) <= 600 else "idle")
        return {"observed_at": now, "controller_version": version.VERSION, "sync_snapshot_stale": sync.get("stale", True),
                "agents": sorted(rows.values(), key=lambda r: r["wg_ip"])}

    def alerts(self):
        health = self.health()
        alerts = []
        def add(code, scope, severity, message):
            alerts.append({"code": code, "scope": scope, "severity": severity, "message": message})
        runtime_age = health["runtime_age_seconds"]
        controller_age = health["controller_snapshot_age_seconds"]
        for name, age in (("runtime", runtime_age), ("controller", controller_age)):
            if age is None:
                add("source_unknown", name, "info", "Chưa có thời điểm cập nhật hợp lệ")
            elif age > 120:
                add("source_stale", name, "warning", "Snapshot quá 120 giây")
        for gateway in health["gateways"]:
            ip = gateway["wg_ip"]
            streak = gateway["export_error_streak"]
            if controller_age is not None and controller_age <= 120:
                if streak is not None and streak >= 3:
                    add("export_errors", ip, "warning", f"Export lỗi liên tiếp: {streak}")
                age = gateway["export_age_seconds"]
                if age is not None and age > 900:
                    add("export_old", ip, "warning", "Export thành công gần nhất quá 15 phút")
            if runtime_age is not None and runtime_age <= 120:
                age = gateway["ack_age_seconds"]
                if age is not None and age > 1200:
                    add("ack_old", ip, "warning", "ACK gần nhất quá 20 phút")
        return {"observed_at": health["observed_at"], "alerts": alerts}

    def activity(self):
        """Latest observed signals and admin changes, without exposing raw logs."""
        events = [{"time": row["time"], "type": "admin_" + row["operation"], "target": row["target"]}
                  for row in self.audit_rows()[:30]]
        sync, runtime = self.sync_status(), self.runtime_status()
        for row in sync["gateways"]:
            if row.get("last_export_ok"):
                events.append({"time": row["last_export_ok"], "type": "export_ok", "target": row["wg_ip"]})
        for ip, stamp in runtime["reports"].items():
            if stamp:
                events.append({"time": stamp, "type": "sync_ok", "target": ip})
        for row in runtime["gateway_peer_status"]:
            if row["reported_at"]:
                events.append({"time": row["reported_at"], "type": "peer_report", "target": row["gateway_ip"]})
        events.sort(key=lambda item: item["time"], reverse=True)
        return {"activity": events[:50], "observed_at": int(time.time())}

    def audit_rows(self):
        with self.reading() as con:
            if not self.has_table(con, "admin_api_audit"):
                return []
            return [{"id": r[0], "time": r[1], "operation": r[2], "target": r[3],
                     "before": json.loads(r[4]), "after": json.loads(r[5])}
                    for r in con.execute("SELECT id,ts,operation,target,before_json,after_json FROM admin_api_audit ORDER BY id DESC LIMIT 100")]

    def audit_page(self, limit=25, before=None, operation=None, target=None):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise Problem(400, "Invalid audit limit")
        if before is not None and (type(before) is not int or not 1 <= before <= 999999999999999999):
            raise Problem(400, "Invalid audit cursor")
        if operation is not None and operation not in ("label", "stage", "edit_pending", "delete_pending", "grant", "revoke", "switch", "revoke_all", "gateway_role", "allowed_ips", "vps_move", "agent_apply", "web_action"):
            raise Problem(400, "Invalid audit operation")
        if target is not None:
            target = valid_ip(target)
        clauses, args = [], []
        if before is not None:
            clauses.append("id < ?")
            args.append(before)
        if operation is not None:
            clauses.append("operation = ?")
            args.append(operation)
        if target is not None:
            clauses.append("(target = ? OR target LIKE ? OR target LIKE ?)")
            args.extend((target, target + "/%", "%/" + target))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.reading() as con:
            if not self.has_table(con, "admin_api_audit"):
                return {"audit": [], "next_before": None}
            rows = con.execute("SELECT id,ts,operation,target,before_json,after_json FROM admin_api_audit"
                               + where + " ORDER BY id DESC LIMIT ?", (*args, limit + 1)).fetchall()
            items = [{"id": r[0], "time": r[1], "operation": r[2], "target": r[3], "before": json.loads(r[4]), "after": json.loads(r[5]),
                      "text": in_words(r[2], r[3], json.loads(r[4]), json.loads(r[5]))} for r in rows[:limit]]
            return {"audit": items, "next_before": items[-1]["id"] if len(rows) > limit else None}

    @staticmethod
    def _audit_safe(value):
        if isinstance(value, dict):
            return {str(k): Store._audit_safe(v) for k, v in value.items()
                    if not any(word in str(k).lower() for word in ('key', 'secret', 'token', 'password', 'code'))}
        if isinstance(value, list):
            return [Store._audit_safe(v) for v in value]
        return value

    def audit_export(self, fmt='json'):
        rows = self.audit_rows()
        safe = [{**row, 'before': self._audit_safe(row['before']), 'after': self._audit_safe(row['after'])} for row in rows]
        if fmt == 'json':
            return json.dumps({'audit': safe}, ensure_ascii=False).encode()
        if fmt != 'csv':
            raise Problem(400, 'Định dạng audit không hợp lệ')
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(('id', 'time', 'operation', 'target', 'before', 'after'))
        for row in safe:
            writer.writerow((row['id'], row['time'], row['operation'], row['target'],
                             json.dumps(row['before'], ensure_ascii=False), json.dumps(row['after'], ensure_ascii=False)))
        return output.getvalue().encode()

    def audit_restore_preview(self, audit_id):
        with self.reading() as con:
            if not self.has_table(con, "admin_api_audit"):
                raise Problem(404, "Audit entry not found")
            row = con.execute("SELECT operation,target,before_json FROM admin_api_audit WHERE id=?", (audit_id,)).fetchone()
            if not row or row[0] not in ("grant", "revoke"):
                raise Problem(404, "Restorable link audit not found")
            parts = row[1].split("/")
            if len(parts) != 2:
                raise Problem(409, "Invalid audit target")
            before = json.loads(row[2])
            if not isinstance(before, dict) or type(before.get("effective")) is not bool:
                raise Problem(409, "Invalid audit state")
        # Preview the current state and requested effective permission. No writes.
        return self.preview_link(parts[0], parts[1], before["effective"])

    def set_link(self, gateway, peer, enabled, expected, allowed_ips=None):
        gateway, peer = valid_ip(gateway), valid_ip(peer)
        if not expected:
            raise Problem(428, "If-Match required")
        with self.writing() as con:
            before, rev, key, role = self.link_state(con, gateway, peer)
            require_revision(expected, rev, "Link revision changed")
            if allowed_ips is not None:
                if not enabled or not before["effective"]:
                    raise Problem(409, "AllowedIPs can only be edited for an effective gateway permission")
                allowed_ips = valid_allowed_ips(allowed_ips, peer)
                candidates = [ipaddress.ip_network(value) for value in allowed_ips.split(",")]
                whole = next((n for n in candidates if 8 <= n.prefixlen < 32 and ipaddress.ip_address(peer) in n), None)
                if whole:
                    raise Problem(409, "%s là cả mạng VPN, không đặt cho một thiết bị. Ô này chỉ nhận dải nằm sau thiết bị" % whole)
                for row in con.execute("""SELECT gp.client_ip,gp.allowed_ips FROM gateway_peers gp
                    JOIN gateways g ON g.wg_ip=gp.client_ip
                    JOIN wg_peer_registry r ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key AND r.active=1
                    WHERE gp.gateway_ip=? AND gp.enabled=1 AND gp.client_ip<>?
                    AND NOT EXISTS (SELECT 1 FROM gateway_peer_denials d
                      WHERE d.gateway_ip=gp.gateway_ip AND d.peer_public_key=g.public_key)""", (gateway, peer)):
                    other_peer = row[0]
                    other_value = valid_allowed_ips(row[1], other_peer) if row[1] else other_peer + "/32"
                    others = [ipaddress.ip_network(value) for value in other_value.split(",")]
                    if any(current.overlaps(other) for current in candidates for other in others):
                        raise Problem(409, "AllowedIPs overlaps an enabled peer on this gateway: " + other_peer)
            # Protect gateway/exit-node relationships from routine revocation.
            if not enabled and role in ("gateway", "dual"):
                raise Problem(409, "Gateway peer revocation requires local administration")
            self.write_link(con, gateway, peer, key, enabled, allowed_ips)
            after, new_rev, _, _ = self.link_state(con, gateway, peer)
            if before != after:
                operation = "allowed_ips" if allowed_ips is not None and before["enabled"] else ("grant" if enabled else "revoke")
                self.audit(con, operation, gateway + "/" + peer, before, after)
                print(version.now(), {"allowed_ips": "Đã lưu AllowedIPs %s cho %s trên gateway %s, chờ agent áp dụng" % (after["allowed_ips"].replace(",", ", "), peer, gateway),
                      "grant": "Đã cấp %s trên gateway %s, chờ agent áp dụng" % (peer, gateway), "revoke": "Đã thu hồi %s trên gateway %s, chờ agent gỡ" % (peer, gateway)}[operation], flush=True)
            return after, new_rev

    @staticmethod
    def write_link(con, gateway, peer, key, enabled, allowed_ips=None):
        now = int(time.time())
        if enabled:
            if allowed_ips is None:
                existing = con.execute("SELECT allowed_ips FROM gateway_peers WHERE gateway_ip=? AND client_ip=?", (gateway, peer)).fetchone()
                allowed_ips = existing[0] if existing and existing[0] else peer + "/32"
            con.execute("DELETE FROM gateway_peer_denials WHERE gateway_ip=? AND peer_public_key=?", (gateway, key))
            con.execute("""INSERT INTO gateway_peers(gateway_ip,client_ip,enabled,updated,allowed_ips,public_key)
                VALUES(?,?,1,?,?,?) ON CONFLICT(gateway_ip,client_ip) DO UPDATE SET
                enabled=1,updated=excluded.updated,allowed_ips=excluded.allowed_ips,public_key=excluded.public_key""",
                (gateway, peer, now, allowed_ips or peer + "/32", key))
        else:
            con.execute("""INSERT INTO gateway_peer_denials(gateway_ip,peer_public_key,revoked_at,reason)
                VALUES(?,?,?,'manual_unregister') ON CONFLICT(gateway_ip,peer_public_key)
                DO UPDATE SET revoked_at=excluded.revoked_at,reason=excluded.reason""", (gateway, key, now))
            con.execute("UPDATE gateway_peers SET enabled=0,updated=? WHERE gateway_ip=? AND client_ip=?", (now, gateway, peer))

    def switch_state(self, con, source, destination, peer):
        source, destination, peer = valid_ip(source), valid_ip(destination), valid_ip(peer)
        if len({source, destination, peer}) != 3:
            raise Problem(400, "Source, destination and peer must differ")
        old, old_rev, key, role = self.link_state(con, source, peer)
        new, new_rev, _, _ = self.link_state(con, destination, peer)
        if role != "client":
            raise Problem(409, "Only client permissions may be switched")
        if not old["effective"]:
            raise Problem(409, "Source permission is not active")
        return {"source": old, "destination": new}, revision([old_rev, new_rev]), key

    def switch_preview(self, source, destination, peer):
        with self.reading() as con:
            before, rev, _ = self.switch_state(con, source, destination, peer)
            after = {"source": {**before["source"], "enabled": False, "denied": True, "effective": False},
                     "destination": {**before["destination"], "enabled": True, "denied": False, "effective": True}}
            return {"before": before, "after": after}, rev

    def switch_link(self, source, destination, peer, expected):
        if not expected:
            raise Problem(428, "If-Match required")
        with self.writing() as con:
            before, rev, key = self.switch_state(con, source, destination, peer)
            require_revision(expected, rev, "Switch revision changed")
            self.write_link(con, destination, peer, key, True)
            self.write_link(con, source, peer, key, False)
            after = {"source": self.link_state(con, source, peer)[0],
                     "destination": self.link_state(con, destination, peer)[0]}
            self.audit(con, "switch", peer, before, after)
            return {"before": before, "after": after}

    def revoke_all_state(self, con, peer):
        peer = valid_ip(peer)
        key, role = self.identity(con, peer)
        if role != "client":
            raise Problem(409, "Only client permissions may be revoked in bulk")
        states, revisions = [], []
        for gateway in self.active_gateway_ips(con):
            state, rev, _, _ = self.link_state(con, gateway, peer)
            states.append(state)
            revisions.append(rev)
        return states, revision([peer, key, revisions]), key

    def revoke_all_preview(self, peer):
        with self.reading() as con:
            states, rev, _ = self.revoke_all_state(con, peer)
            return {"peer": peer, "gateways": [s["gateway"] for s in states if s["effective"]]}, rev

    def revoke_all(self, peer, expected):
        if not expected:
            raise Problem(428, "If-Match required")
        with self.writing() as con:
            states, rev, key = self.revoke_all_state(con, peer)
            require_revision(expected, rev, "Peer permissions changed")
            for state in states:
                if state["effective"]:
                    self.write_link(con, state["gateway"], peer, key, False)
            after, _, _ = self.revoke_all_state(con, peer)
            if states != after:
                self.audit(con, "revoke_all", peer, states, after)
            return {"peer": peer, "revoked": sum(s["effective"] for s in states)}

    def set_label(self, peer, label, expected):
        peer = valid_ip(peer)
        self.validate_label(label)
        if not expected:
            raise Problem(428, "If-Match required")
        with self.writing() as con:
            key, role, before = self.peer_identity(con, peer)
            con.execute("CREATE TABLE IF NOT EXISTS admin_api_labels (wg_ip TEXT PRIMARY KEY, public_key TEXT NOT NULL, label TEXT NOT NULL)")
            rev = revision([peer, key, before])
            require_revision(expected, rev, "Peer revision changed")
            if role == "pending":
                con.execute("UPDATE admin_api_pending SET label=? WHERE wg_ip=?", (label, peer))
            else:
                con.execute("INSERT INTO admin_api_labels VALUES(?,?,?) ON CONFLICT(wg_ip) DO UPDATE SET public_key=excluded.public_key,label=excluded.label", (peer, key, label))
            if before != label:
                self.audit(con, "label", peer, before, label)
            return {"wg_ip": peer, "label": label}, revision([peer, key, label])

    def get_peer(self, peer):
        peer = valid_ip(peer)
        with self.reading() as con:
            key, role, label = self.peer_identity(con, peer)
            return {"wg_ip": peer, "role": role, "public_key": key, "label": label}, revision([peer, key, label])

    def peer_detail(self, peer):
        peer = valid_ip(peer)
        with self.reading() as con:
            key, role, label = self.peer_identity(con, peer)
            identity = {"wg_ip": peer, "role": role, "public_key": key, "label": label}
            row = con.execute("""SELECT active,last_seen FROM wg_peer_registry
                WHERE wg_ip=? AND public_key=?""", (peer, key)).fetchone()
            rows = con.execute("""SELECT gp.gateway_ip,gp.client_ip,gp.enabled,gp.allowed_ips,
                EXISTS(SELECT 1 FROM gateway_peer_denials d WHERE d.gateway_ip=gp.gateway_ip
                  AND d.peer_public_key=p.public_key) AS denied, r.active, gp.updated
                FROM gateway_peers gp JOIN gateways g ON g.wg_ip=gp.gateway_ip
                JOIN gateways p ON p.wg_ip=gp.client_ip
                LEFT JOIN wg_peer_registry r ON r.wg_ip=p.wg_ip AND r.public_key=p.public_key
                WHERE (gp.gateway_ip=? OR gp.client_ip=?) AND gp.gateway_ip<>gp.client_ip
                AND g.role IN ('gateway','dual') ORDER BY gp.gateway_ip,gp.client_ip""", (peer, peer)).fetchall()
            links = [{"gateway": r[0], "peer": r[1], "enabled": bool(r[2]),
                      "allowed_ips": valid_allowed_ips(r[3], r[1]) if r[3] else r[1] + "/32",
                      "denied": bool(r[4]), "effective": bool(r[2] and not r[4] and r[5]), "updated": r[6]}
                     for r in rows]
        runtime, sync = self.runtime_status(), self.sync_status()
        for link in links:
            reported = runtime["reported_routes"].get(link["gateway"], {}).get(link["peer"])
            link["applied"] = route_state(link["allowed_ips"], link.pop("updated"), reported, runtime["problems"].get(link["gateway"], {}).get(link["peer"]), int(time.time()), link["peer"], runtime["manual"].get(link["gateway"], []))
            link["reported"] = reported and {**reported, "matches": same_routes(reported["allowed_ips"], expected(link["allowed_ips"], link["peer"], runtime["manual"].get(link["gateway"])))}
        return {"peer": identity, "registry": {"active": bool(row[0]), "last_seen": row[1]} if row else None,
                "runtime": next((p for p in runtime["peers"] if p["wg_ip"] == peer), None),
                "runtime_updated_at": runtime["runtime_updated_at"],
                "ack_at": runtime["reports"].get(peer),
                "controller_updated_at": sync.get("updated_at"),
                "export": next((g for g in sync["gateways"] if g["wg_ip"] == peer), None),
                "links": links}

    def delete_pending(self, peer, expected):
        peer = valid_ip(peer)
        if not expected:
            raise Problem(428, "If-Match required")
        with self.writing() as con:
            key, role, label = self.peer_identity(con, peer)
            if role != "pending":
                raise Problem(409, "Only pending peers may be deleted")
            rev = revision([peer, key, label])
            require_revision(expected, rev, "Peer revision changed")
            con.execute("DELETE FROM admin_api_pending WHERE wg_ip=?", (peer,))
            self.audit(con, "delete_pending", peer, {"label": label}, None)
            return {"deleted": peer}


# GET /admin/v1/<name> endpoints that return a Store method unchanged.
SIMPLE_GETS = {
    "health": "health", "alerts": "alerts", "activity": "activity",
    "runtime": "runtime_status", "gateway-runtime": "gateway_runtime",
    "agent-connections": "agent_connections", "sync-status": "sync_status",
    "overview": "overview", "matrix": "permission_matrix",
    "ui-config": "ui_config",
}


STATIC_FILES = {
    "/": ("ui.html", "text/html; charset=utf-8"),
    "/ui.js": ("ui.js", "application/javascript; charset=utf-8"),
    "/rules.js": ("rules.js", "application/javascript; charset=utf-8"),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "PeerAdmin"
    basic_auth = True
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, format, *args):
        pass  # Never log credentials or arbitrary request targets.

    def reply(self, status, data, etag=None):
        body = json.dumps(data, ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        if status == 401 and self.basic_auth:
            self.send_header("WWW-Authenticate", 'Basic realm="Peer Admin", charset="UTF-8"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        if etag:
            self.send_header("ETag", '"' + etag + '"')
            # Proxies may rewrite ETag when compressing responses.
            self.send_header("X-Admin-Revision", '"' + etag + '"')
        self.end_headers()
        self.wfile.write(body)

    def authorize(self):
        """Raise Problem unless this request may use the API."""
        host = self.headers.get("Host", "").lower()
        if host not in self.server.allowed_hosts:
            raise Problem(403, "Host not allowed")
        origin = self.headers.get("Origin")
        if self.headers.get("Sec-Fetch-Site") == "cross-site" or (origin is not None and origin not in ("http://" + host, "https://" + host)):
            raise Problem(403, "Origin not allowed")
        supplied = self.headers.get("Authorization", "")
        bearer_ok = hmac.compare_digest(supplied.encode(), ("Bearer " + self.server.token).encode())
        basic_ok = False
        if supplied.startswith("Basic "):
            try:
                decoded = base64.b64decode(supplied[6:], validate=True)
                basic_ok = hmac.compare_digest(decoded, ("admin:" + self.server.token).encode())
            except (ValueError, binascii.Error):
                pass
        if not (bearer_ok or basic_ok):
            raise Problem(401, "Unauthorized")
        if self.command != "GET" and (basic_ok or origin is not None) and self.headers.get("X-Admin-Request") != "1":
            raise Problem(403, "Admin request header required")

    def dispatch(self):
        try:
            self.authorize()
            path = urlsplit(self.path)
            if path.fragment:
                raise Problem(400, "Fragments are unsupported")
            if path.path == "/admin/v1/audit-page" and self.command == "GET":
                try:
                    params = parse_qs(path.query, keep_blank_values=True, strict_parsing=True, max_num_fields=4)
                    if set(params) - {"limit", "before", "operation", "target"} or any(len(v) != 1 for v in params.values()):
                        raise ValueError
                    def integer(name, default=None):
                        if name not in params:
                            return default
                        value = params[name][0]
                        if not value.isascii() or not value.isdigit() or len(value) > 18:
                            raise ValueError
                        return int(value)
                    data = self.server.store.audit_page(integer("limit", 25), integer("before"),
                                            params.get("operation", [None])[0], params.get("target", [None])[0])
                except ValueError:
                    raise Problem(400, "Invalid audit query") from None
                return self.reply(200, data)
            if path.path == "/admin/v1/audit-export" and self.command == "GET":
                fmt = parse_qs(path.query, keep_blank_values=True).get('format', ['json'])[0]
                content = self.server.store.audit_export(fmt)
                self.send_response(200)
                self.send_header('Content-Type', 'text/csv; charset=utf-8' if fmt == 'csv' else 'application/json; charset=utf-8')
                self.send_header('Content-Disposition', 'attachment; filename="wg-audit.%s"' % ('csv' if fmt == 'csv' else 'json'))
                self.send_header('Content-Length', str(len(content)))
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.end_headers()
                self.wfile.write(content)
                return
            if path.query:
                raise Problem(400, "Query parameters are unsupported")
            if self.command == "GET" and path.path in STATIC_FILES:
                filename, content_type = STATIC_FILES[path.path]
                body = Path(__file__).with_name(filename).read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
                self.end_headers()
                self.wfile.write(body)
                return
            parts = path.path.strip("/").split("/")
            store = self.server.store
            if self.command == "GET" and len(parts) == 3 and parts[:2] == ["admin", "v1"] and parts[2] in SIMPLE_GETS:
                return self.reply(200, getattr(store, SIMPLE_GETS[parts[2]])())
            if parts == ["admin", "v1", "gateway-admin"] and self.command == "GET":
                return self.reply(200, {"peers": store.gateway_admin_list(),
                    "enabled": os.environ.get("ADMIN_GATEWAY_ROLES_ENABLED") == "1"})
            if len(parts) == 4 and parts[:3] == ["admin", "v1", "gateway-admin"]:
                if self.command == "GET":
                    data, rev = store.gateway_admin_get(parts[3])
                elif self.command == "PATCH":
                    body = self.read_json()
                    if set(body) != {"role"}:
                        raise Problem(400, "Role required")
                    data, rev = store.gateway_admin_role(parts[3], body["role"], self.headers.get("If-Match"))
                else:
                    raise Problem(405, "Method not allowed")
                return self.reply(200, data, rev)
            if parts == ["admin", "v1", "audit"] and self.command == "GET":
                return self.reply(200, {"audit": store.audit_rows()})
            if len(parts) == 5 and parts[:3] == ["admin", "v1", "audit"] and parts[4] == "restore-preview" and self.command == "GET":
                if not parts[3].isdigit() or len(parts[3]) > 18:
                    raise Problem(400, "Invalid audit ID")
                data, rev = store.audit_restore_preview(int(parts[3]))
                return self.reply(200, data, rev)
            if len(parts) == 6 and parts[:3] == ["admin", "v1", "preview"] and self.command == "GET":
                if parts[3] not in ("grant", "revoke"):
                    raise Problem(400, "Invalid operation")
                data, rev = store.preview_link(parts[4], parts[5], parts[3] == "grant")
                return self.reply(200, data, rev)
            if len(parts) == 6 and parts[:3] == ["admin", "v1", "switch-preview"] and self.command == "GET":
                data, rev = store.switch_preview(parts[3], parts[4], parts[5])
                return self.reply(200, data, rev)
            if len(parts) == 6 and parts[:3] == ["admin", "v1", "switch"] and self.command == "POST":
                if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0") != "0":
                    raise Problem(400, "Request body must be empty")
                return self.reply(200, store.switch_link(parts[3], parts[4], parts[5], self.headers.get("If-Match")))
            if len(parts) == 4 and parts[:3] == ["admin", "v1", "revoke-all-preview"] and self.command == "GET":
                data, rev = store.revoke_all_preview(parts[3])
                return self.reply(200, data, rev)
            if len(parts) == 4 and parts[:3] == ["admin", "v1", "revoke-all"] and self.command == "POST":
                if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0") != "0":
                    raise Problem(400, "Request body must be empty")
                return self.reply(200, store.revoke_all(parts[3], self.headers.get("If-Match")))
            if len(parts) == 5 and parts[:3] == ["admin", "v1", "gateways"] and parts[4] == "peers" and self.command == "GET":
                return self.reply(200, {"gateway": valid_ip(parts[3]), "peers": store.gateway_peers(parts[3])})
            if parts == ["admin", "v1", "peers"]:
                if self.command == "GET":
                    return self.reply(200, {"peers": store.peers()})
                if self.command == "POST":
                    body = self.read_json()
                    if set(body) != {"wg_ip", "public_key", "label"}:
                        raise Problem(400, "wg_ip, public_key and label required")
                    return self.reply(201, store.stage_peer(body["wg_ip"], body["public_key"], body["label"]))
                raise Problem(405, "Method not allowed")
            if len(parts) == 4 and parts[:3] == ["admin", "v1", "peers"]:
                if self.command == "GET":
                    data, rev = store.get_peer(parts[3])
                elif self.command == "PATCH":
                    body = self.read_json()
                    if set(body) != {"label"}:
                        raise Problem(400, "Only label may be changed")
                    data, rev = store.set_label(parts[3], body["label"], self.headers.get("If-Match"))
                elif self.command == "DELETE":
                    if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0") != "0":
                        raise Problem(400, "Request body must be empty")
                    return self.reply(200, store.delete_pending(parts[3], self.headers.get("If-Match")))
                else:
                    raise Problem(405, "Method not allowed")
                return self.reply(200, data, rev)
            if len(parts) == 5 and parts[:3] == ["admin", "v1", "peers"] and parts[4] == "detail" and self.command == "GET":
                return self.reply(200, store.peer_detail(parts[3]))
            if len(parts) == 5 and parts[:3] == ["admin", "v1", "peers"] and parts[4] == "pending" and self.command == "PATCH":
                body = self.read_json()
                if set(body) != {"wg_ip", "public_key", "label"}:
                    raise Problem(400, "wg_ip, public_key and label required")
                return self.reply(200, store.edit_pending(parts[3], body["wg_ip"], body["public_key"],
                                                         body["label"], self.headers.get("If-Match")))
            if len(parts) == 5 and parts[:3] == ["admin", "v1", "links"]:
                if self.command == "GET":
                    data, rev = store.get_link(parts[3], parts[4])
                elif self.command in ("PUT", "DELETE"):
                    allowed_ips = None
                    length = self.content_length()
                    if self.command == "PUT" and length > 0:
                        body = self.read_json()
                        if set(body) != {"allowed_ips"}:
                            raise Problem(400, "Only allowed_ips may be changed on a link")
                        allowed_ips = body["allowed_ips"]
                    elif self.headers.get("Transfer-Encoding") or length != 0:
                        raise Problem(400, "Request body must be empty")
                    try:
                        data, rev = store.set_link(parts[3], parts[4], self.command == "PUT", self.headers.get("If-Match"), allowed_ips)
                    except Problem as exc:
                        raise Problem(exc.status, exc.message, "quyền hoặc AllowedIPs của %s trên gateway %s" % (parts[4][:15], parts[3][:15])) from None
                else:
                    raise Problem(405, "Method not allowed")
                return self.reply(200, data, rev)
            raise Problem(404, "Not found")
        except Problem as exc:
            if self.command != "GET" and exc.status not in (401, 403) and (exc.status, exc.message) != (404, "Not found"):  # No such address: nobody tried to save anything.
                failure(self.server.store, exc.what or "%s %s" % (self.command, self.path.partition("?")[0][:80]), exc.message)
            self.reply(exc.status, {"error": exc.message})
        except sqlite3.Error:
            self.reply(503, {"error": "Database unavailable"})
        except OSError:
            raise  # The visitor left.
        except Exception as exc:  # Not foreseen. The page still has to hear something.
            traceback.print_exc()
            self.reply(500, {"error": "Lỗi trong chương trình (%s). Xem log container." % type(exc).__name__})

    def read_json(self):
        if self.headers.get("Transfer-Encoding") or self.headers.get_content_type() != "application/json":
            raise Problem(400, "JSON body required")
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BODY:
                raise ValueError
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError
            return body
        except (ValueError, UnicodeError, TimeoutError):
            raise Problem(400, "Invalid JSON body") from None

    def content_length(self):
        raw = self.headers.get("Content-Length", "0")
        try:
            length = int(raw)
        except (TypeError, ValueError):
            raise Problem(400, "Invalid Content-Length") from None
        if length < 0 or length > MAX_BODY:
            raise Problem(413, "Request body too large")
        return length

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = dispatch
