"""Run the live agent or a read-only preflight, with a local status dashboard."""
import base64
import msvcrt
import hmac
import http.client
from http.server import BaseHTTPRequestHandler
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
from health_writer import HealthWriter
import nas_interfaces
import nas_install
import nas_gateway_check
import nas_agent_api
import nas_telemetry
from nas_link_activity import Bidirectional
import nas_tabs
import nas_backup
import nas_chain
from modules import sync_relay, sync_state
import nas_database
import nas_machine
import nas_manual
import nas_move
import nas_address
import nas_key
import nas_password
import nas_rdp
import nas_port
import nas_routes
import nas_switch
import nas_update
import nas_wake
import store
import flow
import suite
import wg_forward
import wg_tunnel
import win
import win_routes
nas_routes.apply = win_routes.networks
import main as launcher

STATE = store.STATE
INSTALLED_BY_WIZARD = store.configured()
LOCK = threading.Lock()
SNAPSHOT = {"peers": [], "error": "Starting"}
MODE = os.environ.get("NAS_AGENT_MODE", "shadow")
if MODE not in ("shadow", "active"):
    raise SystemExit("Invalid NAS_AGENT_MODE")

_HEALTH_WRITER = None
_LAST_HEALTH = None
_DATABASE_FAILED = False

def remember(write):
    """Record history. A full disk must not stop synchronization, so report it once."""
    global _DATABASE_FAILED
    try:
        write()
        _DATABASE_FAILED = False
    except Exception as exc:
        if not _DATABASE_FAILED:
            record_event("Không ghi được database: " + type(exc).__name__)
        _DATABASE_FAILED = True

def health(status, **fields):
    global _HEALTH_WRITER, _LAST_HEALTH
    if status != _LAST_HEALTH:
        words = {"ok": "bình thường", "starting": "đang khởi động", "paused": "tạm dừng", "restarting": "đang kết nối lại", "error": "có lỗi", "empty_export": "chưa có thiết bị nào được cấp"}.get(status, status)
        record_event("Đồng bộ: " + words)
        if INSTALLED_BY_WIZARD:
            remember(lambda: store.record_event("Đồng bộ: " + words))
        _LAST_HEALTH = status
    if _HEALTH_WRITER is None or _HEALTH_WRITER.directory != STATE:
        _HEALTH_WRITER = HealthWriter(STATE)
    _HEALTH_WRITER.write({"status": status, "mode": MODE, **fields})

# Keep all mutable files outside the image and avoid logging credentials.
import modules.state as state
import modules.endpoint_history as history
import modules.logger as logger
state.STATE_FILE = str(STATE / "managed_peers.json")
history.STATE_FILE = str(STATE / "controller_endpoints.json")
if INSTALLED_BY_WIZARD:  # One database replaces the separate JSON files.
    state.load_managed_keys, state.save_managed_keys = store.load_managed_keys, store.save_managed_keys
    history.load_endpoint_history = store.load_endpoint_history
    history.save_endpoint_history = store.save_endpoint_history

from urllib.parse import parse_qs
from nas_console import CSRF, action as console_action, page as console_page, send as console_send
CONTROL_LOCK = threading.RLock()
RESTART_REQUESTED = threading.Event()
ROUTES_FAILED = threading.Event()
JOURNAL = nas_telemetry.Journal(STATE)
LOG_LOCK = threading.Lock()
LAST_ROUTINE = {}
PAUSE_FILE = STATE / "sync-paused"
DIAG_LOCK = threading.Lock()
DIAG = {"updated": 0, "peers": {}}

def record_event(event, docker=True):
    JOURNAL.add(event)
    if docker:
        print(nas_telemetry.timestamp(), str(event)[:300], flush=True)


sync_state.SINK = lambda *args: record_event(sync_state.describe(*args))

def set_pause(paused):
    with CONTROL_LOCK:
        if paused:
            PAUSE_FILE.touch(exist_ok=True)
        else:
            PAUSE_FILE.unlink(missing_ok=True)
        record_event("Đã làm: tạm dừng đồng bộ" if paused else "Đã làm: tiếp tục đồng bộ")

def agent_control(action):
    if MODE != "active":
        raise ValueError("Chỉ điều khiển ở chế độ active")
    if action == "update":
        return nas_update.start(agent, agent.request_controller, record_event)
    if action in ("auto-update-on", "auto-update-off"):
        on = action.endswith("-on")
        nas_update.set_auto(on)
        record_event("Đã làm: %s tự cập nhật từ Controller" % ("bật" if on else "tắt"))
        return {"status": "ok", "auto_update": on}
    with CONTROL_LOCK:
        if action == "restart":
            if PAUSE_FILE.exists():
                raise ValueError("Hãy tiếp tục sync trước khi restart")
            RESTART_REQUESTED.set()
            record_event("Đã làm: kết nối lại VPS")
        else:
            set_pause(action == "pause")

def host_address(allowed):
    """The address of a peer: its /32 inside the managed network, or ''."""
    for item in allowed.split(","):
        try:
            net = ipaddress.ip_network(item.strip(), strict=True)
        except ValueError:
            continue
        if net.version == 4 and net.prefixlen == 32 and net.network_address in agent.MANAGED_NETWORK:
            return str(net.network_address)
    return ""

def controller_link(current):
    """Which Controller this agent uses, and the tunnel that leads there."""
    where = str(agent.cfg["controller"])
    key = next((k for k, p in current.items() if where + "/32" in p["allowed_ips"].split(",")), "")
    peer = current.get(key, {})
    return {"address": "%s:%s" % (where, agent.cfg["port"]), "version": agent.CONTROLLER["version"], "key": key,
            "endpoint": peer.get("endpoint", ""), "handshake": peer.get("latest_handshake", 0), "wg_ip": agent.cfg["wg_ip"]}

def labels(export):
    """Names that the administrator gave on the Controller."""
    return {p["public_key"]: p["label"][:80] for p in export["peers"]
            if isinstance(p.get("label"), str) and p["label"].isprintable()}

def console_snapshot():
    try:
        status = json.loads(suite.read_text(STATE / "health.json"))
    except (OSError, ValueError):
        status = {"status": "unknown"}
    status["interface"] = agent.cfg["interface"]
    status["sync_interval"] = agent.cfg.get("sync_interval")
    try:
        current = recent(agent.cfg["interface"], dump)
        status["controller"] = controller_link(current)
        saved = history.load_endpoint_history()
        with DIAG_LOCK:
            desired = dict(DIAG["peers"])
            status["export_observed_at"] = DIAG["updated"]
        observed_at = int(time.time())
        peers = [{"key": key[:12], "public_key": key, "allowed_ips": p["allowed_ips"],
                  "ip": host_address(p["allowed_ips"]), "is_controller": key == status["controller"]["key"],
                  "name": desired.get(key, {}).get("label", ""), "through": desired.get(key, {}).get("through", ""),
                  "controller": desired.get(key, {}).get("endpoint"),
                  "wireguard": p["endpoint"],
                  "saved": saved.get(key, {}).get("controller_endpoint"),
                  "handshake": p["latest_handshake"],
                  "rx": p["transfer_rx"], "tx": p["transfer_tx"], "keepalive": p.get("persistent_keepalive"),
                  "connected": flow.link_recent(observed_at, p["latest_handshake"],
                      flow.link_seen(agent.cfg["wg_ip"], key, host_address(p["allowed_ips"])))}
                 for key, p in current.items()]
    except Exception as exc:
        peers = {"error": type(exc).__name__}
    with LOCK:
        rates = dict(SNAPSHOT.get("rates", {}))
        link_activity = dict(SNAPSHOT.get("link_activity", {}))
        activity = dict(SNAPSHOT.get("activity", {}))
        fresh = 0 <= int(time.time()) - SNAPSHOT.get("updated", 0) <= 6
        online_keys = set(SNAPSHOT.get("online_keys", ())) if fresh else set()
    if isinstance(peers, list):
        for p, key in zip(peers, current):
            p.update(rates.get(key, {}) if fresh else {})
            activity_at = flow.wall_stamp(observed_at, time.monotonic(), link_activity.get(key))
            p["link"] = flow.peer_link(observed_at, p["handshake"], activity_at, agent.cfg["wg_ip"],
                                       key, p["ip"], rates=(p.get("rx_bps"), p.get("tx_bps")) if fresh else None)
            p["connected"] = p["link"]["connected"]
            p["traffic_active"] = p["link"]["traffic_active"]
            p["online"] = key in online_keys
            p["activity"] = activity.get(key, 0)
    status["wake"] = nas_wake.view() if INSTALLED_BY_WIZARD else []
    status["moving"] = nas_move.view() if INSTALLED_BY_WIZARD else ""
    status["update"] = nas_update.view(agent.CONTROLLER["version"])
    status["auto_update"] = nas_update.auto_enabled()
    status["auto_update_supported"] = nas_update.supported()
    events = JOURNAL.snapshot()
    return status, peers, events

def inspection():
    """Sharing the network is only this program's job on interfaces that it made."""
    path = wg_tunnel.saved(store.ROOT).get(agent.cfg["interface"])
    network = path and wg_tunnel.forwarded(path)
    shared, reason = wg_forward.status(agent.cfg["interface"], network, fresh=True) if network else (None, "")
    return dict(nas_gateway_check.inspect(agent.cfg, STATE, forwarding="1"), shared=shared, reason=reason)

INSPECTOR = nas_chain.Inspector(inspection)

def console_data(cli_result=''):
    status, peers, events = console_snapshot()
    status['sync_paths'] = sync_state.snapshot(agent.cfg['wg_ip'])
    with CONNECTION_LOCK:
        status['server_connection'] = dict(CONNECTION)
    return console_page(status, peers, events, PAUSE_FILE.exists(), MODE, not nas_install.installed(STATE), cli_result, INSPECTOR.get())

REPEATED = {"PEER ADD", "PEER UPDATE", "PLAN", "APPLY FAILED", "SYNC PARTIAL", "EXPORT INVALID", "EXPORT ERROR", "REGISTER ERROR", "SYNC ERROR"}  # Tried again every few seconds.
SAID = {}

def said_lately(event, message):
    now = time.monotonic()
    for old in [k for k, moment in SAID.items() if now - moment > 600]:
        del SAID[old]
    return SAID.setdefault((event, message), now) != now

def safe_log(event, data=None, level="info"):
    if level != "debug":
        message = nas_telemetry.describe(event, data)
        if not message or event in REPEATED and said_lately(event, message):
            return
        if event == "SYNC OK":
            SAID.clear()  # The next trouble is news again.
            with LOG_LOCK:
                if LAST_ROUTINE.get(event) == message:
                    return
                LAST_ROUTINE[event] = message
        else:
            with LOG_LOCK:
                LAST_ROUTINE.pop("SYNC OK", None)
        record_event(message, docker=False)
        print(nas_telemetry.timestamp(), message, flush=True)
logger.use(safe_log)
import gateway_agent as agent
from modules.wg_dump import dump, recent

try:
    if INSTALLED_BY_WIZARD:
        nas_address.recover(agent)
        nas_backup.adopt()
        nas_install.validate(store.setting("identity"))
    else:
        nas_install.startup(STATE, MODE, agent.cfg)
except Exception as exc:
    raise SystemExit("Interface selection validation failed: " + type(exc).__name__)

def managed_revocation_allowed():
    if MODE != "active":
        return False
    try:
        selected = nas_install.read_record(STATE / nas_install.ACTIVE)
        completed = nas_install.read_record(STATE / nas_install.COMPLETE)
        if not selected or not completed:
            return False
        if any(selected.get(k) != agent.cfg.get(k) for k in ("interface", "wg_ip")):
            return False
        if any(completed.get(k) != selected.get(k) for k in ("interface", "wg_ip")):
            return False
        scope_path = STATE / "managed-scope.json"
        scope = {k: selected[k] for k in ("version", "interface", "wg_ip", "public_key")}
        existing = nas_install.read_record(scope_path)
        if existing is None:
            nas_install.write_record(scope_path, scope)
        elif existing != scope:
            return False
        return True
    except (OSError, ValueError, KeyError, TypeError):
        return False

agent.managed_revocation_allowed = managed_revocation_allowed
agent.udp_report = lambda: nas_port.report(agent) if INSTALLED_BY_WIZARD else None
agent.address_report = lambda: nas_address.report(agent) if INSTALLED_BY_WIZARD else None
def tuned():
    """What is set on this machine only, so that the Controller can show it."""
    path = wg_tunnel.saved(store.ROOT).get(agent.cfg["interface"])
    return {"keepalive": agent.cfg.get("persistent_keepalive", 25), "vps": wg_tunnel.endpoint(path) if path else "", "lan": nas_wake.lan()}
agent.password_report = lambda: {**nas_password.report(), **nas_rdp.report(), "tuned": tuned(), "woken": nas_wake.reports(), "restored": store.setting(nas_backup.DONE) or ""} if INSTALLED_BY_WIZARD else {}
agent.wake_report = lambda: nas_wake.report() if INSTALLED_BY_WIZARD else None
if INSTALLED_BY_WIZARD and MODE == "active":
    agent.signed_in = lambda answer, nonce: nas_key.signed_in(agent, answer, nonce, record_event)
agent.other_problems = lambda: nas_routes.problems(agent.cfg["interface"], agent._GIVEN)
if INSTALLED_BY_WIZARD and MODE == "active":
    agent.with_local = lambda desired: nas_manual.merge(desired, lambda: recent(agent.cfg["interface"], dump))
    agent.own_networks = nas_manual.own
    agent.manual_report = lambda: nas_manual.view(agent.cfg["interface"], agent._GIVEN, recent(agent.cfg["interface"], dump))

def device_names():
    with DIAG_LOCK:
        return {key: p.get("label", "") for key, p in DIAG["peers"].items()}

options = agent.registration_options()
if options.get("enabled") is not True or options.get("role") not in ("gateway", "dual"):
    raise SystemExit("Authenticated gateway registration is required")
agent.cfg["debug"] = False
agent.cfg["peer_status_enabled"] = True

SHADOW_CHECK = None

def shadow_verified():
    if MODE != "shadow" or SHADOW_CHECK is None or PAUSE_FILE.exists():
        return None
    moment, identity = SHADOW_CHECK
    return identity if 0 <= time.monotonic() - moment <= 60 else None


CONNECTION_LOCK = threading.Lock()
CONNECTION = {"attempt": 0, "success": 0, "ok": False,
              "max_age": max(120, int(agent.cfg.get("sync_interval", 2)) + 60) if MODE == "active" else 120}
_export_gateway = agent.export_gateway
_register = agent.register

def record_connection(ok):
    now = int(time.time())
    with CONNECTION_LOCK:
        CONNECTION["attempt"] = now
        CONNECTION["ok"] = ok
        if ok:
            CONNECTION["success"] = now

def tracked_export():
    try:
        result = _export_gateway()
    except Exception:
        record_connection(False)
        raise
    record_connection(isinstance(result, dict) and result.get("status") == "ok")
    return result

def tracked_register():
    try:
        if MODE == "active" and INSTALLED_BY_WIZARD:
            nas_address.tick(agent, record_event)
            nas_port.tick(agent, record_event)  # First: the way back to the VPS.
            nas_move.tick(agent, record_event)  # Also while the new VPS does not answer.
        result = _register()
    except Exception:
        record_connection(False)
        raise
    if not isinstance(result, dict) or result.get("status") != "ok":
        record_connection(False)
        if MODE == "active" and INSTALLED_BY_WIZARD and isinstance(result, dict):
            nas_key.refused(agent, result.get("message"), record_event)
    return result

agent.export_gateway = tracked_export
agent.register = tracked_register


def own_tunnels(result):
    """Asked only when there is a computer to be switched on."""
    try:
        return set(wg_tunnel.interfaces()) if result.get("wake") or result.get("wake_orders") else set()
    except (OSError, ValueError, subprocess.SubprocessError):
        return {agent.cfg["interface"]}


_console_export = agent.export_gateway
def console_export():
    result = _console_export()
    if isinstance(result, dict) and result.get("status") == "ok":
        try:
            desired = agent.build_desired(result)
            with DIAG_LOCK:
                names = labels(result)
                before = DIAG["peers"] if DIAG["updated"] else None
                DIAG["peers"] = {k: {"endpoint": v.get("endpoint"), "label": names.get(k, ""), "through": v["through"]} for k, v in desired.items()}
            for key, new in DIAG["peers"].items():
                if before is not None and new["through"] != before.get(key, {}).get("through", ""):
                    record_event("Nhận từ Controller: %s · %s" % (nas_telemetry.who({"wg_ip": desired[key]["wg_ip"], "name": new["label"]}), new["through"].replace(",", ", ") or "không còn dải nào"))
            with DIAG_LOCK:
                DIAG["updated"] = int(time.time())
            if INSTALLED_BY_WIZARD:
                remember(lambda: store.record_desired(desired))
                for line in (nas_move.heard(result), nas_port.heard(result), nas_address.heard(agent, result), nas_wake.heard(result, own_tunnels(result)), nas_password.heard(result, agent.cfg["registration"]["key"], store.setting("identity")["public_key"]), nas_password.wanted(result, agent.cfg["interface"]), nas_backup.heard(agent, result, store.setting("identity")["public_key"]) if MODE == "active" else ""):
                    if line:
                        record_event(line)
        except Exception:
            record_event("Export diagnostics unavailable")
    return result
agent.export_gateway = console_export

def forget_old(days=None):
    """Delete lines of the journal that are older than was chosen; all of them for 0."""
    days = (store.log_days() if INSTALLED_BY_WIZARD else store.USUAL_DAYS) if days is None else days
    before = time.time() - days * 86400 if days else time.time() + 60
    JOURNAL.forget(nas_telemetry.timestamp(before))
    if INSTALLED_BY_WIZARD:
        remember(lambda: store.forget(int(before)))

def monitor():
    global SNAPSHOT
    previous, trimmed = {}, None
    activity = {}
    traffic = nas_telemetry.Traffic()
    link = Bidirectional()
    while True:
        if trimmed is None or time.monotonic() - trimmed > 3600:
            trimmed = time.monotonic()
            try:
                forget_old()
            except Exception as exc:  # The next hour tries again.
                print("JOURNAL ERROR", type(exc).__name__, flush=True)
        try:
            current = dump(agent.cfg["interface"])
            now = int(time.time())
            moment = next((p["measured"] for p in current.values()), time.monotonic())
            rates, changes = traffic.sample(current, moment)
            online_keys = link.sample(current, moment)
            for key, old, new in changes:
                with DIAG_LOCK:
                    name = DIAG["peers"].get(key, {}).get("label", "")
                peer = {"wg_ip": nas_telemetry.address(current[key]["allowed_ips"]), "name": name}
                record_event("%s đổi địa chỉ: %s → %s" % (nas_telemetry.who(peer), old, new))
            peers = []
            for key, p in current.items():
                counters = (p["transfer_rx"], p["transfer_tx"])
                if key in previous and all(a >= b for a, b in zip(counters, previous[key])):
                    if counters != previous[key]:
                        activity[key] = now
                else:
                    activity.pop(key, None)
                for item in p["allowed_ips"].split(","):
                    try:
                        net = ipaddress.ip_network(item.strip(), strict=True)
                    except ValueError:
                        continue
                    if net.version == 4 and net.prefixlen == 32 and net.network_address in agent.MANAGED_NETWORK:
                        stamp = p["latest_handshake"]
                        peers.append({"ip": str(net.network_address), **rates.get(key, {}), "activity": activity.get(key, 0), "handshake": stamp,
                            "rx": counters[0], "tx": counters[1],
                            "online": key in online_keys,
                            "connected": flow.peer_link(now, stamp, flow.wall_stamp(now, moment, link.activity.get(key)),
                                agent.cfg["wg_ip"], key, str(net.network_address))["connected"]})
                        break
            previous = {k: (v["transfer_rx"], v["transfer_tx"]) for k, v in current.items()}
            activity = {k: v for k, v in activity.items() if k in previous}
            with LOCK:
                SNAPSHOT = {"peers": peers, "updated": now, "rates": rates, "link_activity": dict(link.activity),
                            "online_keys": online_keys, "activity": dict(activity)}
        except Exception as exc:
            with LOCK:
                SNAPSHOT = {"peers": [], "error": type(exc).__name__}
        time.sleep(2)

def reopen_settings(handler, expected):
    """Stop syncing and show the installer with the saved settings."""
    if not hmac.compare_digest(handler.headers.get("Authorization", ""), expected):
        return console_send(handler, 401)
    size = int(handler.headers.get("Content-Length", "0")) if handler.headers.get("Content-Length", "0").isdigit() else 0
    form = parse_qs(handler.rfile.read(size).decode("ascii", "replace")) if 0 < size <= 4096 else {}
    if not INSTALLED_BY_WIZARD or not hmac.compare_digest(form.get("csrf", [""])[0].encode(), CSRF.encode()):
        return console_send(handler, 403)
    store.setup_flag().touch()
    record_event("Đã làm: mở trang sửa cài đặt")
    console_send(handler, 200, REOPENING)
    def restart():
        time.sleep(0.7)
        with CONTROL_LOCK:  # Wait for a running sync to finish.
            launcher.restart()
    threading.Thread(target=restart, daemon=True).start()

def move_controller(config, desired):
    """Save the new Controller and restart; called only after a successful test."""
    with CONTROL_LOCK:
        store.install(config, MODE, store.setting("identity"), desired)
        record_event("Chuyển sang Controller mới")
        launcher.restart()

SWITCH = nas_switch.Switch(lambda: set(dump(agent.cfg["interface"])), move_controller)

REOPENING = """<!doctype html><html lang="vi"><meta charset="utf-8"><title>Sửa cài đặt</title>
<body style="font:16px system-ui;background:#0b1220;color:#e4eaf4;padding:24px"><p id="t">Đang mở trang cài đặt…</p><script>
(async()=>{for(let i=0;i<45;i++){await new Promise(r=>setTimeout(r,1000));
try{if((await(await fetch('/ready',{cache:'no-store'})).json()).phase==='setup'){top.location.href='/install';return}}catch(e){}}
document.getElementById('t').textContent='Chưa mở được. Xem file log.'})()</script></body></html>""".encode()

def legacy_login():
    token = Path("/run/secrets/web-token").read_text().strip()
    if len(token) < 6 or not token.isascii() or ":" in token:
        raise ValueError("Web token must contain at least 6 ASCII characters")
    expected = "Basic " + base64.b64encode(("admin:" + token).encode()).decode()
    return lambda headers: expected

def siblings():
    """Pages of this container, as (label, port, is_current)."""
    if not INSTALLED_BY_WIZARD:
        return []
    current = os.environ.get("NAS_INTERFACE")
    return [("← Tất cả interface", int(os.environ["NAS_MANAGER_PORT"]), False)] + [
        (i["interface"], i["port"], i["interface"] == current) for i in store.manager()["instances"]]

def wizard_login():
    """Accept the manager's session cookie or the shared account."""
    login, session = store.Login(store.manager()["auth"]), os.environ.get("NAS_SESSION", "")
    trusted = "Session " + base64.b64encode(os.urandom(24)).decode()
    def accept(headers):
        if store.session_ok(headers.get("Cookie", ""), session):
            del headers["Authorization"]
            headers["Authorization"] = trusted  # The pages compare this header.
            return trusted
        login.use(store.manager()["auth"])
        return login.expected(headers.get("Authorization", ""))
    return accept

def proxy_guide(handler):
    """Serve /guide, /guide.js and /api/guide from the manager over loopback, so the link stays on this interface's port instead of jumping to the manager port. The manager keeps its CSP nonce in step with the page, so the body and that header are relayed together."""
    host = os.environ.get("NAS_WEB_BIND", "127.0.0.1")
    conn = http.client.HTTPConnection("127.0.0.1" if host == "0.0.0.0" else host,
                                      int(os.environ.get("NAS_MANAGER_PORT") or 0), timeout=10)
    passed = {name: handler.headers[name] for name in ("Cookie", "Authorization") if handler.headers.get(name)}
    try:
        conn.request("GET", handler.path, None, passed)
        reply = conn.getresponse()
        status, body = reply.status, reply.read()
        headers = [(name, reply.headers[name]) for name in
                   ("Content-Type", "Content-Security-Policy", "X-Frame-Options", "Referrer-Policy")
                   if reply.headers.get(name)]
    except (OSError, http.client.HTTPException):
        status, body = 502, "Trang chính của agent chưa trả lời, thử lại sau vài giây.".encode()
        headers = [("Content-Type", "text/plain; charset=utf-8")]
    finally:
        conn.close()
    handler.send_response(status)
    for name, value in headers:
        handler.send_header(name, value)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    handler.wfile.write(body)

def serve():
    accept = wizard_login() if INSTALLED_BY_WIZARD else legacy_login()
    class Handler(BaseHTTPRequestHandler):
        timeout = 20
        def do_POST(self):
            if self.path == '/api/sync-relay-v1':
                return sync_relay.serve(self)
            expected = accept(self.headers)
            if self.path == "/settings/controller" and INSTALLED_BY_WIZARD:
                return nas_switch.post(self, expected, SWITCH)
            if self.path.startswith("/settings/machine/") and INSTALLED_BY_WIZARD:
                return nas_machine.handle(self, expected, agent.cfg["interface"])
            if self.path == "/settings/routes" and INSTALLED_BY_WIZARD:
                return nas_manual.post(self, expected, agent, device_names, record_event, CONTROL_LOCK, PAUSE_FILE.exists, MODE == "active")
            if self.path == "/settings/log" and INSTALLED_BY_WIZARD:
                return nas_database.post(self, expected, forget_old, record_event)
            if self.path == "/settings/reopen":
                return reopen_settings(self, expected)
            if self.path == "/api/v1/agent/control":
                return nas_agent_api.post(self, expected, agent_control, MODE)
            if self.path == "/install":
                return nas_install.post(self, expected, STATE, MODE, agent.cfg, shadow_verified)
            console_action(self, expected, set_pause)
        def log_message(self, *args):
            pass
        def do_GET(self):
            if self.path == "/ready":  # No login: tells the installer page that the agent started.
                return console_send(self, 200, b'{"phase":"agent"}')
            expected = accept(self.headers)
            if not hmac.compare_digest(self.headers.get("Authorization", ""), expected):
                host = re.fullmatch(r"([A-Za-z0-9.-]{1,253})(:\d+)?", self.headers.get("Host", ""))
                if INSTALLED_BY_WIZARD and host and self.path.partition("?")[0] == "/" and not self.headers.get("Authorization"):
                    # The sign-in page is on the shared port; its cookie is valid here too.
                    return console_send(self, 303, location="http://%s:%s/" % (host[1], os.environ["NAS_MANAGER_PORT"]))
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="Windows Agent"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            path = self.path.partition("?")[0]
            if self.path == "/install":
                return nas_install.get(self, STATE, MODE, agent.cfg)
            if path == "/":
                return console_send(self, 200, nas_tabs.render(
                    self.path, not nas_install.installed(STATE), agent.cfg['interface'],
                    INSTALLED_BY_WIZARD, siblings()))
            if path == "/api/v1/flow":
                name = parse_qs(self.path.partition("?")[2]).get("interface", [agent.cfg["interface"]])[0]
                return flow.stream(self, lambda: flow.transfer(name)) if name in nas_interfaces.READER.interfaces() else self.send_error(404)
            if path == "/api/v1/gateway/check":
                return nas_gateway_check.handle(self, agent.cfg, STATE)
            if path in ("/interfaces", "/api/v1/interfaces", "/api/v1/peers", "/console/peers"):
                return nas_interfaces.handle(self)
            if path == "/settings/controller" and INSTALLED_BY_WIZARD:
                return nas_switch.respond(self, 200, SWITCH.view())
            if path.startswith("/settings/machine/") and INSTALLED_BY_WIZARD:
                return nas_machine.handle(self, expected, agent.cfg["interface"])
            if path == "/settings.js":
                body = (Path(__file__).parent / "nas_settings.js").read_bytes()
                self.send_response(200)
                for name, value in (("Content-Type", "application/javascript; charset=utf-8"), ("Cache-Control", "no-cache"), ("X-Content-Type-Options", "nosniff"), ("Content-Length", str(len(body)))):
                    self.send_header(name, value)
                self.end_headers()
                return self.wfile.write(body)
            if path in ("/guide", "/guide.js", "/api/guide"):
                return proxy_guide(self)
            if path == "/settings/routes" and INSTALLED_BY_WIZARD:
                return nas_manual.respond(self, 200, nas_manual.listing(agent, device_names(), PAUSE_FILE.exists()))
            if path == "/database" and INSTALLED_BY_WIZARD:
                return console_send(self, 200, nas_database.page(console_snapshot()[1]))
            if self.path == "/console":
                return console_send(self, 200, console_data())
            if path.startswith("/api/v1/agent/"):
                return nas_agent_api.get(self, expected, console_snapshot, PAUSE_FILE.exists, MODE)
            if path == "/dashboard":  # Merged into the overview; keep old bookmarks working.
                return console_send(self, 303, location="/")
            self.send_error(404)
    server = suite.WebServer((os.environ.get("NAS_WEB_BIND", "127.0.0.1"),
                                  int(os.environ.get("NAS_WEB_PORT", "44344"))), Handler)
    server.serve_forever()

def shadow():
    global SHADOW_CHECK
    while True:
        if PAUSE_FILE.exists():
            SHADOW_CHECK = None
            health("paused", max_age=120)
            time.sleep(2)
            continue
        step = "registration"
        try:
            if agent.SESSION.get("expires", 0) <= time.time() + 60:
                if agent.register().get("status") != "ok":
                    raise RuntimeError("registration")
            step = "export"
            response = agent.export_gateway()
            if response.get("status") != "ok":
                raise RuntimeError("export")
            step = "validation"
            desired = agent.build_desired(response)
            step = "wireguard"
            current = dump(agent.cfg["interface"])
            step = "plan"
            endpoints = history.load_endpoint_history()
            changed_endpoints = {key for key, p in desired.items()
                if p.get("endpoint") and key in endpoints and
                endpoints[key].get("controller_endpoint") != p["endpoint"]}
            plan = agent.plan(current, desired, remove_keys=set(),
                manage_endpoints=agent.cfg.get("manage_endpoints", False),
                refresh_stale_endpoints=False, force_endpoint_keys=changed_endpoints)
            counts = {k: len(v) for k, v in plan.items()}
            # A blank export requires human review before cutover.
            health("ok" if desired else "empty_export", planned=counts, max_age=120)
            SHADOW_CHECK = None
            if desired and not any(counts.values()) and (STATE / nas_install.PENDING).exists():
                identity = nas_install.candidate(agent.cfg["interface"], agent.cfg["wg_ip"])
                SHADOW_CHECK = (time.monotonic(), identity)
        except Exception as exc:
            SHADOW_CHECK = None
            health("error", step=step, error=type(exc).__name__, max_age=120)
            print("Shadow check failed", step, type(exc).__name__, flush=True)
        time.sleep(20)

def claim_interface(name):
    """Refuse a second controlling agent on this computer."""
    guard = win.one_per_name("wg-nas-agent-active-" + name)
    if guard is None:
        raise SystemExit("Đã có agent khác đang điều khiển " + name)
    return guard

def active():
    # Container writers share this lock. The host service must also be stopped.
    if not (STATE / "cutover-approved").exists():
        raise SystemExit("Active mode requires host cutover approval")
    lock = (STATE / "writer.lock").open("w")
    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    guard = claim_interface(agent.cfg["interface"])  # Held until this process ends.
    try:  # Devices come from outside: their handshake, and then what they send through the tunnel.
        win.allow(agent.cfg["interface"], win.listening(agent.cfg["interface"]), agent.MANAGED_NETWORK)
    except (OSError, subprocess.SubprocessError) as exc:
        record_event("LỖI: không mở được Windows Firewall: " + type(exc).__name__)
    run_sync = agent.sync
    def original():
        with CONTROL_LOCK:
            if PAUSE_FILE.exists():
                return {"status": "paused"}
            if RESTART_REQUESTED.is_set():
                RESTART_REQUESTED.clear()
                agent.SESSION.update(id=None, key=None, expires=0)
                return {"status": "restarting", "reason": "controller"}
            if INSTALLED_BY_WIZARD:
                nas_port.tick(agent, record_event)
            if INSTALLED_BY_WIZARD and nas_address.tick(agent, record_event):
                return {"status": "restarting", "reason": "controller"}
            if INSTALLED_BY_WIZARD and nas_move.tick(agent, record_event):
                return {"status": "restarting", "reason": "controller"}
            result = run_sync()
            if result.get("status") in ("ok", "partial"):
                nas_routes.tick(agent.cfg["interface"], agent._LAST_DESIRED, recent(agent.cfg["interface"], dump), agent.MANAGED_NETWORK, record_event)
                if INSTALLED_BY_WIZARD:
                    try:
                        nas_backup.tick(agent)
                    except Exception as exc:  # A copy must never stop the synchronization.
                        print("BACKUP ERROR", type(exc).__name__, flush=True)
                    try:
                        nas_update.auto(agent, agent.request_controller, record_event)
                    except Exception as exc:  # Auto-update must never stop the synchronization.
                        print("AUTOUPDATE ERROR", type(exc).__name__, flush=True)
            try:
                added, failed = win_routes.ensure(agent.cfg["interface"], agent.MANAGED_NETWORK)
                if added:
                    record_event("Đã thêm %d route /32 cho thiết bị" % added)
                if failed and not ROUTES_FAILED.is_set():
                    ROUTES_FAILED.set()
                    record_event("Không thêm được %d route /32" % failed)
                elif not failed:
                    ROUTES_FAILED.clear()
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                if not ROUTES_FAILED.is_set():
                    ROUTES_FAILED.set()
                    record_event("Không đọc được bảng route: " + type(exc).__name__)
            return result
    interval = max(1, min(3600, int(agent.cfg.get("sync_interval", 2))))
    def tracked():
        try:
            result = original()
            waiting = INSTALLED_BY_WIZARD and str(result.get("reason", "")).startswith("empty export")
            health(result["status"] if result.get("status") in ("paused", "restarting", "ok") else
                   "empty_export" if waiting else "error", max_age=interval + 120)
            if result.get("status") == "ok" and not nas_install.installed(STATE):
                try:
                    selection = nas_install.read_record(STATE / nas_install.ACTIVE)
                    if selection is not None:
                        nas_install.complete(STATE, selection)
                except (OSError, ValueError):
                    record_event("Install lock failed")
            return result
        except Exception as exc:
            health("error", error=type(exc).__name__, max_age=interval + 120)
            raise
    agent.sync = tracked
    agent.main()

if __name__ == "__main__":
    health("starting", max_age=120)
    threading.Thread(target=monitor, daemon=True).start()
    web = threading.Thread(target=serve, daemon=True)
    web.start()
    # Fail startup if the dashboard cannot bind or read its token.
    time.sleep(1)
    if not web.is_alive():
        raise SystemExit("Web dashboard failed to start")
    shadow() if MODE == "shadow" else active()
