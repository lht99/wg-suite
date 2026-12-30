"""Opt-in, process-local sync observations. Never authorizes requests."""
import hmac
import ipaddress
import json
import os
import time
import tempfile
from pathlib import Path

from modules.agent_registration import session_key, session_secret, sign_request, WG_NETWORK
import suite
import version

_COMMANDS = {"agent_register_v2", "agent_register_v3", "agent_export_v2", "agent_export_v3"}
_REGISTER = {"agent_register_v2", "agent_register_v3"}
_REASONS = {
    "missing session", "session expired or invalid", "registration disabled",
    "invalid registration signature", "stale registration timestamp",
    "invalid registration nonce", "replayed registration nonce",
    "invalid session signature", "stale session request", "invalid session nonce",
    "replayed session request", "export unavailable", "invalid registration role",
    "invalid node identity", "invalid peer inventory",
    "node does not match pre-provisioned database identity",
}


def signed_claim(request):
    """Identify a signed claim even after a session is lost. Shared-key identity only."""
    try:
        secret = os.environ.get("WG_AGENT_REGISTRATION_KEY", "")
        if len(secret) < 32:
            return None
        command = request.get("cmd")
        raw_ip = request.get("wg_ip" if command in _REGISTER else "gateway_ip")
        if not isinstance(raw_ip, str) or len(raw_ip) > 15:
            return None
        address = ipaddress.IPv4Address(raw_ip)
        if address not in WG_NETWORK:
            return None
        signature = request.get("signature")
        if not isinstance(signature, str) or len(signature) != 64:
            return None
        if command in _REGISTER:
            import gateway_keys
            keys = gateway_keys.secrets_of(request.get("public_key"))
        elif command in ("agent_export_v2", "agent_export_v3"):
            token = request.get("session_id")
            if not isinstance(token, str) or not 1 <= len(token) <= 128:
                return None
            keys = [session_key(session_secret(token), token)]
        else:
            return None
        if not any(hmac.compare_digest(signature.encode(), sign_request(request, key).encode()) for key in keys):
            return None
        return str(address)
    except (ValueError, TypeError, UnicodeError):
        return None


class SyncDiagnostics:
    """Counters since process start; summaries are emitted on incoming traffic."""
    def __init__(self, emit, clock=time.monotonic, wall=time.time):
        self.emit = emit
        self.clock = clock
        self.wall = wall
        self.rows = {}
        self.last_summary = clock()
        self.last_diag = {}
        self.unattributed_errors = 0
        self.last_file_attempt = float("-inf")

    def observe(self, request, response):
        if not isinstance(request, dict) or not isinstance(response, dict):
            return
        cmd = request.get("cmd")
        if not isinstance(cmd, str) or cmd not in _COMMANDS:
            return
        now = self.clock()
        ip = signed_claim(request)
        ok = response.get("status") == "ok"
        if ip is None:
            if not ok:
                self.unattributed_errors += 1
            return
        row = self.rows.setdefault(ip, {"register_ok": 0, "register_error": 0,
            "export_ok": 0, "export_error": 0, "export_error_streak": 0,
            "last_register_ok": None, "last_export_ok": None, "agent_version": None})
        kind = "register" if cmd in _REGISTER else "export"
        row[kind + ("_ok" if ok else "_error")] += 1
        message = str(response.get("message") or "")[:100]
        # Concise event lines, always on, one per notable change — like the agent's log, easy to follow in docker logs.
        if ok:
            if kind == "register":
                fresh = version.clean(request.get("agent_version"))
                if fresh != row["agent_version"]:
                    self.emit("AGENT", ip, "đăng ký, bản", fresh or "?")
                row["agent_version"] = fresh
            else:
                if row["export_error_streak"] >= 3:
                    self.emit("AGENT", ip, "đồng bộ lại bình thường")
                row["export_error_streak"] = 0
            row["last_" + kind + "_ok"] = int(self.wall())
        else:
            if kind == "register":
                self.emit("AGENT", ip, "đăng ký bị từ chối:", message)
            else:
                row["export_error_streak"] += 1
                if row["export_error_streak"] == 1:
                    self.emit("AGENT", ip, "đồng bộ lỗi:", message)
            reason = message if message in _REASONS else "other"
            key = (ip, cmd, reason)
            if now - self.last_diag.get(key, float("-inf")) >= 30:
                self.last_diag[key] = now
                self.emit("SYNC_DIAG", ip, cmd, reason)
        # The long per-gateway counters stay opt-in (WG_SYNC_STATS=1); the event lines above replace them for day-to-day use.
        if os.environ.get("WG_SYNC_STATS") == "1":
            self.write_status(now)
            if now - self.last_summary >= 300:
                for gw, counters in sorted(self.rows.items()):
                    self.emit("SYNC_STATS", json.dumps({"gateway": gw, **counters}, sort_keys=True))
                self.emit("SYNC_STATS_UNATTRIBUTED", self.unattributed_errors)
                self.last_summary = now

    def write_status(self, now):
        """Publish a sanitized snapshot when explicitly configured."""
        target = os.environ.get("WG_SYNC_STATUS_FILE")
        if not target or now - self.last_file_attempt < 30:
            return
        self.last_file_attempt = now
        temp = None
        try:
            path = Path(target)
            payload = {"version": 1, "updated_at": int(self.wall()),
                       "gateways": [{"wg_ip": ip, **row} for ip, row in sorted(self.rows.items())]}
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                             prefix=".sync-status-", delete=False) as f:
                temp = f.name
                json.dump(payload, f, separators=(",", ":"))
            os.chmod(temp, 0o600)
            suite.put_in_place(temp, path)
        except OSError:
            self.emit("SYNC_STATUS_WRITE_ERROR")
        finally:
            if temp:
                try:
                    os.unlink(temp)
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
