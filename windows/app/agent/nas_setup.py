"""Installer of one interface: enter settings, test the Controller connection, save, start.

Nothing is written before a test succeeds. The registration key is never sent back
to the browser and never logged.
"""
import hmac
from http.server import BaseHTTPRequestHandler
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import threading
import time

import modules.logger as logger
logger.use(None)  # Requests must not reach a log.
import connection_code
import main
import nas_discover
import keep
import nas_install
import nas_pair
from nas_interfaces import READER
from health_writer import HealthWriter
import store
import suite
import version
import win_legacy

INTERFACE = os.environ.get('NAS_INTERFACE', '')  # Set when this port manages one interface.
PORT = int(os.environ.get('NAS_WEB_PORT', '44344'))
IMPORT = Path('/import/config.json')
TEST_VALID = 600
EXTRA = ('sync_ack_enabled', 'manage_endpoints', 'refresh_stale_endpoints',
         'endpoint_stale_after', 'rx_idle_after', 'allow_empty_export')
LOCK = threading.RLock()
OLD = None  # The earlier agent of this tunnel, if there is one.
DRAFT = {}       # Imported or saved settings, including the key.
TESTED = None    # The last settings that passed the connection test.
PAIRING = None   # Open approval request, used instead of typing the key.
LOGIN = None     # Shared account from the manager page.


class Invalid(ValueError):
    pass


def interfaces():
    result = []
    for name in READER.interfaces():
        if INTERFACE and name != INTERFACE:
            continue
        try:
            public, addresses = nas_install.inspect_interface(name)
        except (ValueError, OSError, subprocess.SubprocessError):
            continue
        result += [{'interface': name, 'wg_ip': ip, 'public_key': public} for ip in addresses]
    return result


def network_of(name, address):
    """The interface's own network, which is also the Controller's."""
    try:
        shown = subprocess.run(['ip', '-j', '-4', 'address', 'show', 'dev', name], check=True,
                               capture_output=True, text=True, timeout=5).stdout
        for link in json.loads(shown):
            for item in link.get('addr_info', ()):
                if item.get('local') == address and 16 <= int(item.get('prefixlen', 32)) <= 30:
                    return str(ipaddress.ip_interface('%s/%s' % (address, item['prefixlen'])).network)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        pass
    if ipaddress.ip_address(address) in ipaddress.ip_network('100.100.100.0/24'):
        return '100.100.100.0/24'
    return str(ipaddress.ip_network(address + '/24', strict=False))


def clean_import(data):
    """Keep only settings the agent understands, with safe types."""
    if not isinstance(data, dict):
        raise Invalid('Tệp cấu hình phải là một đối tượng JSON.')
    registration = data.get('registration')
    result = {k: data[k] for k in ('controller', 'port', 'interface', 'wg_ip', 'sync_interval',
                                   'persistent_keepalive') + EXTRA if k in data}
    if isinstance(registration, dict):
        result['registration'] = {k: registration[k] for k in ('key', 'role') if isinstance(registration.get(k), str)}
    if not isinstance(result.get('controller'), str):
        raise Invalid('Tệp này không có địa chỉ Controller, có thể không phải config.json của agent.')
    return result


def public_draft():
    """Draft values for the form. The key itself stays on the server."""
    registration = DRAFT.get('registration', {})
    fields = {k: DRAFT[k] for k in ('controller', 'port', 'interface', 'wg_ip', 'sync_interval',
                                    'persistent_keepalive') if k in DRAFT}
    return dict(fields, role=registration.get('role', 'gateway'), has_key=bool(registration.get('key')))


def number(form, name, title, low, high):
    value = form.get(name)
    if isinstance(value, str) and value.strip().isascii() and value.strip().isdigit():
        value = int(value)
    if type(value) is not int or not low <= value <= high:
        raise Invalid('%s phải là số từ %d đến %d.' % (title, low, high))
    return value


def build_config(form):
    controller = str(form.get('controller', '')).strip()
    if not re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', controller):
        raise Invalid('Địa chỉ Controller phải là IP hoặc tên miền, không kèm http:// hay port.')
    key = str(form.get('key') or '').strip() or DRAFT.get('registration', {}).get('key', '')
    if len(key) < 32 or not key.isascii() or not key.isprintable() or ' ' in key:
        raise Invalid('Khóa đăng ký phải có ít nhất 32 ký tự, giống WG_AGENT_REGISTRATION_KEY trên Controller.')
    if form.get('role') not in ('gateway', 'dual'):
        raise Invalid('Chọn vai trò gateway hoặc dual.')
    name, _, address = str(form.get('selection', '')).partition('|')
    if not any((name, address) == (i['interface'], i['wg_ip']) for i in interfaces()):
        raise Invalid('Chọn interface WireGuard đang có trên máy Windows.')
    config = {k: DRAFT[k] for k in EXTRA if k in DRAFT}
    config.setdefault('sync_ack_enabled', True)
    config.update(controller=controller, port=number(form, 'port', 'Port Controller', 1, 65535),
                  interface=name, wg_ip=address, wg_network=network_of(name, address), debug=False,
                  sync_interval=number(form, 'sync_interval', 'Chu kỳ đồng bộ', 1, 3600),
                  persistent_keepalive=number(form, 'persistent_keepalive', 'Keepalive', 0, 65535),
                  registration={'enabled': True, 'role': form['role'], 'key': key})
    return config


def explain(message, identity):
    """Turn a Controller or socket error into something the user can act on."""
    text = str(message)
    known = (
        ('invalid registration signature', 'Khóa đăng ký không khớp với WG_AGENT_REGISTRATION_KEY trên Controller.'),
        ('refused encryption', 'Khóa đăng ký không khớp với WG_AGENT_REGISTRATION_KEY trên Controller (hoặc Controller chưa lên bản 126).'),
        ('cannot decrypt', 'Khóa đăng ký không khớp với WG_AGENT_REGISTRATION_KEY trên Controller.'),
        ('stale registration timestamp', 'Đồng hồ máy Windows và Controller lệch quá 60 giây. Bật đồng bộ giờ (NTP) trên cả hai.'),
        ('node does not match', 'Controller chưa có gateway %s với public key %s. Thêm peer này trên web VPS và đặt vai trò '
                                'gateway, rồi kiểm tra lại.' % (identity['wg_ip'], identity['public_key'])),
        ('outside managed WireGuard subnet', 'Controller quản lý dải IP khác, không chứa %s của interface này.' % identity['wg_ip']),
        ('registration disabled', 'Controller chưa bật đăng ký agent (thiếu WG_AGENT_REGISTRATION_KEY).'))
    for part, answer in known:
        if part in text:
            return answer
    return 'Controller trả lời: ' + text[:200]


def load_agent(config):
    store.CANDIDATE = config
    import gateway_agent as agent
    agent.cfg.clear()
    agent.cfg.update(json.loads(json.dumps(config)))
    agent.SESSION.update(id=None, key=None, expires=0)
    return agent


def check(config):
    """Run the real agent protocol read-only. Return (steps, result or None)."""
    steps = []

    def step(name, ok, detail):
        steps.append({'name': name, 'ok': ok, 'detail': detail})
        return ok

    try:
        identity = nas_install.candidate(config['interface'], config['wg_ip'])
        agent = load_agent(config)
        current = agent.dump(config['interface'])
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        step('WireGuard trên máy Windows', False, 'Không đọc được interface %s. Kiểm tra interface đang chạy.' % config['interface'])
        return steps, None
    step('WireGuard trên máy Windows', True, '%s · %s · %d peer' % (config['interface'], config['wg_ip'], len(current)))

    address = '%s:%d' % (config['controller'], config['port'])
    try:
        socket.create_connection((config['controller'], config['port']), timeout=5).close()
    except socket.gaierror:
        step('Kết nối tới Controller', False, 'Không tìm thấy tên miền %s.' % config['controller'])
        return steps, None
    except ConnectionRefusedError:
        step('Kết nối tới Controller', False, '%s từ chối kết nối. Kiểm tra port và Controller đang chạy.' % address)
        return steps, None
    except OSError:
        step('Kết nối tới Controller', False, 'Không tới được %s. Kiểm tra địa chỉ, firewall và tunnel WireGuard.' % address)
        return steps, None
    step('Kết nối tới Controller', True, address)

    try:
        answer = agent.register()
        if answer.get('status') != 'ok' and answer.get('message') == 'authenticated registration failed':
            answer = {'status': 'error', 'message': REJECTED.get('message', 'từ chối đăng ký')}
    except Exception as exc:
        answer = {'status': 'error', 'message': type(exc).__name__}
    if not step('Đăng ký và xác thực', answer.get('status') == 'ok', 'Khóa đăng ký đúng, gateway được chấp nhận.'
                if answer.get('status') == 'ok' else explain(answer.get('message'), identity)):
        return steps, None

    try:
        export = agent.export_gateway()
        if export.get('status') != 'ok':
            step('Tải cấu hình đồng bộ', False, explain(export.get('message'), identity))
            return steps, None
        desired = agent.build_desired(export)
    except Exception as exc:
        step('Tải cấu hình đồng bộ', False, 'Cấu hình nhận được không hợp lệ: ' + str(exc)[:200])
        return steps, None
    plan = agent.plan(current, desired, remove_keys=set(), refresh_stale_endpoints=False,
                      manage_endpoints=config.get('manage_endpoints', False))
    extra = len(set(current) - set(desired))
    step('Tải cấu hình đồng bộ', True, 'Nhận %d peer, chữ ký hợp lệ.%s' %
         (len(desired), '' if desired else ' Chưa có client nào được cấp quyền trên gateway này.'))
    step('So sánh với WireGuard', True, 'Khi điều khiển: thêm %d, cập nhật %d peer. %s' %
         (len(plan['add']), len(plan['update']),
          '%d peer ngoài Controller được giữ nguyên.' % extra if extra else 'Không có peer lạ.'))
    return steps, {'config': config, 'identity': identity, 'desired': desired,
                   'plan': {'peers': len(desired), 'add': len(plan['add']), 'update': len(plan['update']), 'extra': extra}}


# register() replaces the Controller's reason with a general message; keep the reason.
REJECTED = {}


def watch_controller():
    import gateway_agent as agent
    original = agent.request_controller
    if getattr(original, 'watched', False):
        return
    def request(payload, host, port, *args, **kwargs):
        answer = original(payload, host, port, *args, **kwargs)
        REJECTED.clear()
        if isinstance(answer, dict) and answer.get('status') != 'ok':
            REJECTED['message'] = str(answer.get('message', ''))
        return answer
    request.watched = True
    agent.request_controller = request


def run_test(form):
    global TESTED
    with LOCK:
        TESTED = None
        config = build_config(form)
        store.CANDIDATE = config
        watch_controller()
        steps, result = check(config)
        if result:
            TESTED = dict(result, at=time.monotonic())
        return {'ok': bool(result), 'steps': steps, 'plan': result and result['plan']}


def previous_ownership(identity):
    """Take over keys recorded by the same interface before it had a database."""
    if store.path().exists():
        return (), None
    folder = store.ROOT  # Earlier versions kept a single agent directly in /state.
    try:
        if nas_install.read_record(folder / nas_install.ACTIVE) != identity:
            return (), None
        import modules.state as state
        import modules.endpoint_history as history
        state.STATE_FILE = str(folder / 'managed_peers.json')
        history.STATE_FILE = str(folder / 'controller_endpoints.json')
        return state.load_managed_keys(), history.load_endpoint_history()
    except (OSError, ValueError):
        return (), None


def save(form):
    global TESTED
    with LOCK:
        if TESTED is None or time.monotonic() - TESTED['at'] > TEST_VALID:
            raise Invalid('Kết quả kiểm tra đã cũ. Hãy kiểm tra kết nối lại.')
        mode = form.get('mode')
        if mode not in ('shadow', 'active'):
            raise Invalid('Chọn chế độ chạy.')
        if mode == 'active' and form.get('stopped') is not True:
            raise Invalid('Xác nhận không còn agent máy Windows khác đang điều khiển interface này.')
        identity = TESTED['identity']
        old = win_legacy.for_interface(identity['interface']) if mode == 'active' else None
        if old and old['active']:
            if not old['task']:
                raise Invalid('Agent cũ (win_gateway_agent.py) đang chạy bằng tay cho %s. Hãy đóng nó rồi thử lại.' % identity['interface'])
            if form.get('replace') != old['task']:
                raise Invalid('Agent cũ (tác vụ %s) đang quản lý %s. Tải lại trang rồi xác nhận thay thế.' % (old['task'], identity['interface']))
            if not win_legacy.stop(old):
                raise Invalid('Agent cũ chưa dừng hẳn. Đợi một phút rồi thử lại.')
            print('Đã dừng và tắt agent cũ: ' + old['task'], flush=True)
        try:
            nas_install.validate(identity)
        except (ValueError, OSError, subprocess.SubprocessError):
            raise Invalid('Interface đã thay đổi. Hãy kiểm tra kết nối lại.')
        managed, history = previous_ownership(identity)
        scope = store.STATE / 'managed-scope.json'
        if scope.exists() and nas_install.read_record(scope) != identity:
            scope.unlink()  # The runner writes it again for the new identity.
        if mode == 'active':
            nas_install.write_record(store.STATE / nas_install.ACTIVE, identity)
            (store.STATE / 'cutover-approved').touch()
        nas_install.write_record(store.STATE / nas_install.COMPLETE, {
            'version': 1, 'interface': identity['interface'], 'wg_ip': identity['wg_ip'],
            'completed_at': int(time.time())})
        store.install(TESTED['config'], mode, identity, TESTED['desired'], managed, history)
        store.setup_flag().unlink(missing_ok=True)
        fresh_draft().unlink(missing_ok=True)  # It holds the registration key.
        TESTED = None
    print('Đã lưu cài đặt và tạo database. Đang khởi động agent.', flush=True)
    return {'ok': True}


def cancel():
    if not store.configured():
        raise Invalid('Chưa có cài đặt nào để quay lại.')
    store.setup_flag().unlink(missing_ok=True)
    return {'ok': True}


def do_import(body):
    """`body` is an uploaded config.json, or empty to read the mounted one."""
    with LOCK:
        if not body:
            if not IMPORT.is_file():
                raise Invalid('Không thấy config.json được gắn vào container.')
            body = IMPORT.read_bytes()[:65537]
        if body.lstrip().startswith(connection_code.PREFIX.encode()):
            try:
                host, port, key = connection_code.decode(body.decode('ascii'))
            except (ValueError, TypeError):
                raise Invalid('Mã kết nối không đúng hoặc bị thiếu. Hãy sao chép lại từ web VPS.') from None
            DRAFT.update(controller=host, port=port, registration=dict(DRAFT.get('registration', {}), key=key))
            return public_draft()
        try:
            data = clean_import(json.loads(body))
        except (ValueError, UnicodeError) as exc:
            raise exc if isinstance(exc, Invalid) else Invalid('config.json không phải JSON hợp lệ.')
        DRAFT.clear()
        DRAFT.update(data)
        return public_draft()


def find(selection):
    selected = next((i for i in interfaces() if '%s|%s' % (i['interface'], i['wg_ip']) == selection), None)
    if selected is None:
        raise Invalid('Chọn interface WireGuard đang có trên máy Windows.')
    name, address = selected['interface'], selected['wg_ip']
    saved = DRAFT.get('port')
    try:
        return nas_discover.find(name, address, network_of(name, address), str(DRAFT.get('controller') or ''),
                                 (saved,) if type(saved) is int else nas_discover.PORTS)
    except (KeyError, ValueError, OSError, StopIteration, subprocess.SubprocessError):
        raise Invalid('Không đọc được %s. Kiểm tra interface đang chạy.' % name)


def fresh_draft():
    """Written by nas_join: the VPS has already approved this interface."""
    return store.STATE / 'draft.json'


def pair(form):
    global PAIRING
    host, port = nas_pair.address(form)
    selected = next((i for i in interfaces() if '%s|%s' % (i['interface'], i['wg_ip']) == form.get('selection')), None)
    if selected is None:
        raise Invalid('Chọn interface WireGuard đang có trên máy Windows.')
    if PAIRING:
        PAIRING.cancelled.set()
    def approved(key):
        with LOCK:
            DRAFT['registration'] = dict(DRAFT.get('registration', {}), key=key, **({'role': pairing.role} if pairing.role else {}))
    pairing = nas_pair.Pairing(host, port, selected, approved)
    pairing.start()
    PAIRING = pairing
    return pairing.view()


def restart_soon():
    threading.Timer(0.7, main.restart).start()


class Handler(BaseHTTPRequestHandler):
    timeout = 20

    def log_message(self, *args):
        pass

    def reply(self, code, body, kind='application/json', headers=()):
        import nas_web
        body = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        if kind == 'text/html':
            body = nas_web.expand(body)
        headers = [(k, nas_web.url(v) if k == 'Location' else v) for k, v in headers]
        self.send_response(code)
        for name, value in (('Content-Type', kind + '; charset=utf-8'), ('Content-Length', str(len(body))),
                            ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff'),
                            ('X-Frame-Options', 'DENY'), ('Referrer-Policy', 'no-referrer'), *headers):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        if store.session_ok(self.headers.get('Cookie', ''), os.environ.get('NAS_SESSION', '')):
            return True
        if os.environ.get('NAS_WEB_PREFIX'):
            return False
        header = self.headers.get('Authorization', '')
        LOGIN.use(store.manager()['auth'])
        return bool(header) and hmac.compare_digest(header.encode(), LOGIN.expected(header).encode())

    def do_GET(self):
        path = self.path.partition('?')[0]
        if path == '/ready':
            return self.reply(200, {'phase': 'setup'})
        if path == '/':
            return self.reply(303, b'', headers=[('Location', '/install')])
        if path == '/install':
            if not self.allowed():
                return self.reply(401, b'', headers=[('WWW-Authenticate', 'Basic realm="Windows Agent"')])
            page = Path(__file__).with_name('nas_setup.html').read_bytes()
            nonce = secrets.token_urlsafe(16)
            policy = ("default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; img-src data:; "
                      "script-src 'nonce-%s'; base-uri 'none'; form-action 'none'" % nonce)
            return self.reply(200, page.replace(b'__NONCE__', nonce.encode()), 'text/html',
                              [('Content-Security-Policy', policy)])
        if path == '/install/state':
            if not self.allowed():
                return self.reply(401, {'error': 'Hãy đăng nhập lại.'})
            editing = store.configured()
            return self.reply(200, {'interface': INTERFACE, 'port': PORT, 'interfaces': interfaces(),
                                    'manager': int(os.environ.get('NAS_MANAGER_PORT', PORT)),
                                    'draft': public_draft(), 'mounted': IMPORT.is_file(),
                                    'editing': editing, 'mode': store.setting('mode') if editing else None,
                                    'approved': not editing and fresh_draft().is_file(), 'version': version.VERSION,
                                    'old': {'task': OLD['task'], 'active': OLD['active'], 'unknown': OLD.get('unknown', False)} if OLD else None})
        if path == '/install/pair':
            if not self.allowed():
                return self.reply(401, {'error': 'Hãy đăng nhập lại.'})
            return self.reply(200, PAIRING.view() if PAIRING else {'state': 'idle'})
        self.reply(404, {'error': 'Không tìm thấy'})

    def do_POST(self):
        # A custom header cannot be sent by a form or another site without a CORS preflight.
        if self.headers.get('X-Setup') != '1':
            return self.reply(403, {'error': 'Yêu cầu không hợp lệ'})
        try:
            size = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            size = -1
        if not 0 <= size <= 65536:
            return self.reply(413, {'error': 'Dữ liệu quá lớn'})
        body = self.rfile.read(size)
        try:
            if not self.allowed():
                return self.reply(401, {'error': 'Hãy đăng nhập lại.'})
            if self.path == '/install/import':
                return self.reply(200, do_import(body))
            form = json.loads(body or b'{}')
            if not isinstance(form, dict):
                raise Invalid('Dữ liệu không hợp lệ')
            if self.path == '/install/find':
                return self.reply(200, find(form.get('selection')))
            if self.path == '/install/pair':
                try:
                    return self.reply(200, pair(form))
                except ValueError as exc:
                    raise Invalid(str(exc))
            if self.path == '/install/test':
                return self.reply(200, run_test(form))
            if self.path in ('/install/save', '/install/cancel'):
                result = save(form) if self.path.endswith('save') else cancel()
                suite.tell('lưu cài đặt agent' if self.path.endswith('save') else 'hủy sửa cài đặt agent')
                self.reply(200, result)
                return restart_soon()
            self.reply(404, {'error': 'Không tìm thấy'})
        except Invalid as exc:
            suite.tell({'/install/save': 'lưu cài đặt agent', '/install/test': 'thử kết nối', '/install/pair': 'xin duyệt', '/install/import': 'nhập cài đặt cũ'}.get(self.path, 'cài đặt agent'), '', exc)
            self.reply(400, {'error': str(exc)})
        except (ValueError, AttributeError):
            self.reply(400, {'error': 'Dữ liệu không hợp lệ'})
        except Exception as exc:
            print('Lỗi cài đặt:', type(exc).__name__, flush=True)
            self.reply(500, {'error': 'Không lưu được (%s). Kiểm tra quyền ghi thư mục state.' % type(exc).__name__})


def prepare():
    global LOGIN
    LOGIN = store.Login(store.manager()['auth'])
    if store.configured():
        DRAFT.update(store.setting('config'))
        print('Đang sửa cài đặt. Đồng bộ dừng cho tới khi lưu hoặc hủy.', flush=True)
    elif fresh_draft().is_file():
        DRAFT.update(clean_import(keep.unpack(json.loads(suite.read_text(fresh_draft())))))


def serve():
    try:
        HealthWriter(store.STATE).write({'status': 'setup', 'max_age': 120})
    except OSError as exc:
        raise SystemExit('Không ghi được thư mục state: ' + type(exc).__name__)
    prepare()
    global OLD
    OLD = win_legacy.for_interface(INTERFACE) if INTERFACE else None
    if OLD and not OLD.get('unknown') and not DRAFT:
        try:
            DRAFT.update(clean_import(win_legacy.draft(OLD)))
        except Invalid:
            pass
    def beat():
        writer = HealthWriter(store.STATE)
        while True:
            time.sleep(15)
            writer.write({'status': 'setup', 'max_age': 120})
    threading.Thread(target=beat, daemon=True).start()
    server = suite.WebServer((os.environ.get('NAS_WEB_BIND', '127.0.0.1'), PORT), Handler)
    import nas_web
    nas_web.announce(server)
    server.serve_forever()


if __name__ == '__main__':
    serve()
