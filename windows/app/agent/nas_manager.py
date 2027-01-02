"""Web page that starts first: account, interface scan, and one agent per interface."""
import hmac
from http.server import BaseHTTPRequestHandler
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback
from urllib.parse import parse_qs

import healthcheck
import keep
import nas_client
import nas_install
import nas_join
import nas_pair
import nas_password
import nas_rdp
import nas_update
from nas_interfaces import READER
import flow
import qr
import store
import suite
import totp
import version
import wg_forward
import wg_tunnel
import win
import win_legacy
import win_routes
nas_client.BESIDE = win_routes.beside
nas_client.LET_IN = win.let_in
import nas_web

HERE = Path(__file__).resolve().parent
BIND = os.environ.get('NAS_WEB_BIND', '127.0.0.1')
PORT = int(os.environ.get('NAS_WEB_PORT', '44344'))
SESSION = secrets.token_urlsafe(32)  # Signs the cookies. New on every container start; shared with the agents.
LOCK = threading.RLock()
REQUESTS = threading.Condition()
POSTS_IN_FLIGHT = {}
RATE_LOCK = threading.Lock()
RATE = {}
STOPPING = threading.Event()
CHILDREN = {}
LEGACY = {}
CODE, FAILURES = '', 0
JOIN = None  # Open request of a máy Windows without an interface.


class Invalid(ValueError):
    more = {}


class SetUp(Invalid):
    """The password is right, and the Controller wants a code, but no phone was set up yet."""
    def __init__(self, shown):
        super().__init__('Controller yêu cầu đăng nhập hai lớp. Quét mã QR rồi nhập mã 6 số để tiếp tục.')
        self.more = {'set_up': shown}


class NeedCode(Invalid):
    """The password is right; the code of the phone is missing."""
    more = {'need_code': True}


def new_code():
    global CODE, FAILURES
    CODE, FAILURES = '%08d' % secrets.randbelow(10 ** 8), 0
    show_code()


def show_code():
    print('MÃ CÀI ĐẶT: %s  (nhập tại http://%s:%d)' % (CODE, BIND, PORT), flush=True)
    print('Hoặc mở thẳng: http://%s:%d/agent/#ma=%s' % (BIND, PORT, CODE), flush=True)


def write(data):
    nas_install.write_record(store.manager_path(), dict(data, version=1))


def child_environment(name, port):
    return dict(os.environ, NAS_CHILD='1', NAS_INTERFACE=name, NAS_WEB_PORT=str(port),
                NAS_WEB_BIND=nas_web.LOOPBACK, NAS_WEB_PREFIX=nas_web.interface_path(name).rstrip('/'),
                NAS_MANAGER_BIND=BIND, NAS_MANAGER_PORT=str(PORT), NAS_SESSION=SESSION, NAS_ROOT=str(store.ROOT),
                NAS_STATE_DIR=str(store.ROOT / name))


class Child(threading.Thread):
    """Keep one interface running. A failure here never touches the others."""
    def __init__(self, name, port):
        super().__init__(daemon=True)
        self.label, self.port, self.process = name, None, None
        self.ready = threading.Event()
        self.stopping, self.lock = threading.Event(), threading.Lock()
        self.environment = child_environment(name, port)

    def run(self):
        delay = 2
        while not self.stopping.is_set():
            started = time.monotonic()
            with self.lock:
                if self.stopping.is_set():
                    return
                self.process = subprocess.Popen([sys.executable, '-B', '-u', str(HERE / 'main.py')],
                                                env=self.environment, stdout=subprocess.PIPE, encoding='utf-8',
                                                stderr=subprocess.STDOUT, errors='replace')
            for line in self.process.stdout:
                marker = line.strip().split()
                if len(marker) == 2 and marker[0] == 'NAS_WEB_READY' and marker[1].isdigit():
                    port = int(marker[1])
                    if 0 < port < 65536:
                        self.port = port
                        self.ready.set()
                    continue
                print('[%s] %s' % (self.label, line.rstrip()), flush=True)
            code = self.process.wait()
            self.ready.clear()
            self.port = None
            if self.stopping.is_set():
                return
            # A planned restart ends with 0; only failures wait longer each time.
            delay = 1 if code == 0 else 2 if time.monotonic() - started > 60 else min(60, delay * 2)
            print('[%s] Tiến trình dừng (mã %s), chạy lại sau %d giây' % (self.label, code, delay), flush=True)
            self.stopping.wait(delay)

    def stop(self):
        with self.lock:
            self.stopping.set()
            if self.process is not None and self.process.poll() is None:
                self.process.terminate()
        self.join(8)
        if self.process is not None and self.process.poll() is None:
            self.process.kill()


def start(name, port):
    (store.ROOT / name).mkdir(mode=0o700, exist_ok=True)
    CHILDREN[name] = Child(name, 0)
    CHILDREN[name].start()
    print('[%s] Trang quản lý ở %s' % (name, nas_web.interface_path(name)), flush=True)


def port_free(port):
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name == 'posix':
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind((nas_web.LOOPBACK, port))
        return True
    except OSError:
        return False
    finally:
        probe.close()


def suggest_port(taken):
    for port in range(PORT + 1, min(PORT + 200, 65536)):
        if port not in taken and port_free(port):
            return port
    raise Invalid('Không tìm được port trống. Hãy nhập port.')


def suggest_udp():
    """A free UDP port to prefill for a new interface, or 0 when none is free right now (the page still opens)."""
    try:
        return wg_tunnel.free_udp()
    except wg_tunnel.Failed:
        return 0


def udp_closed(path):
    """Whether the firewall of a Linux machine drops the WireGuard port. Windows has its own view."""
    look = getattr(wg_forward, 'port_open', None)
    return bool(look) and look('udp', wg_tunnel.listen_port(path)) is False


def scan_problem(exc):
    """A message that fits this machine and carries the real reason, instead of guessing at the cause."""
    traceback.print_exc()  # Into the agent log, so the whole stack is kept.
    reason = ' '.join(str(exc).split())[:200] or type(exc).__name__
    if version.VERSION.endswith('-win'):
        return ('Không đọc được WireGuard trên máy này (%s). Mở ứng dụng WireGuard xem tunnel còn chạy không, '
                'và cài lại WG Agent bằng Install.cmd (chuột phải, Run as administrator) để agent chạy đủ quyền.' % reason)
    return 'Không quét được WireGuard. Kiểm tra container có quyền NET_ADMIN và mạng host (%s).' % reason


def firewall_view(name, path):
    try:
        return win.firewall_view(name, str(path and wg_tunnel.network(path) or store.managed_network(store.saved_config(store.ROOT / name / 'agent.db') or {})))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def scan():
    """Interfaces on the máy Windows, plus managed ones that are missing right now."""
    managed = {i['interface']: i['port'] for i in store.manager()['instances']}
    own = wg_tunnel.saved(store.ROOT)
    found = {}
    for name in READER.interfaces():
        try:
            found[name] = nas_install.inspect_interface(name)[1]
        except (ValueError, OSError, subprocess.SubprocessError):
            found[name] = []
    clients = nas_client.names()
    rows, blocked = [], {name: wg_tunnel.refused(store.ROOT, name) for name in own}
    for name in sorted(found.keys() | managed.keys() | set(clients)):
        if name in clients:
            running = nas_client.RUNNING.get(name)
            rows.append({'interface': name, 'addresses': found.get(name), 'port': None, 'own': True, 'rules': None, 'firewall': None, 'client': running.view() if running else None})
            continue
        saved = store.saved_config(store.ROOT / name / 'agent.db') if name in managed else None
        row = {'interface': name, 'controller': '%s:%s' % (saved['controller'], saved['port']) if saved else '', 'addresses': found.get(name), 'port': managed.get(name), 'state': 'new',
               'own': name in own, 'rules': wg_tunnel.rules_complete(store.ROOT, name) if name in own else None, 'why': wg_forward.reason(name), 'windows_firewall': firewall_view(name, own.get(name)) if name in managed else None,
               'firewall': dict(blocked[name], text=firewall_text(blocked[name]), mask=str(ipaddress.ip_network(blocked[name]['network']).netmask)) if blocked.get(name) else None,
               **({'udp_closed': udp_closed(own[name]), 'network': str(wg_tunnel.network(own[name]) or ''), 'relay': wg_tunnel.relayed(own[name]), 'listen_port': wg_tunnel.listen_port(own[name]), 'vps': wg_tunnel.endpoint(own[name]), 'keepalive': store.keepalive(store.ROOT / name / 'agent.db')} if name in own else {})}
        if name in managed:
            try:
                status = json.loads(suite.read_text(store.ROOT / name / 'health.json')).get('status')
            except (OSError, ValueError):
                status = None
            row['state'] = ('setup' if status == 'setup' else 'ok' if healthcheck.healthy(store.ROOT / name)
                            else status if status in ('paused', 'empty_export') else 'error')
        rows.append(row)
    return rows


def suggested():
    """Address of the Controller that made the installation package, or None. Only fills in the form."""
    try:
        found = json.loads(suite.read_text(store.ROOT / 'controller.json', 'utf-8-sig'))
        host, port = nas_pair.address(found)
        return {'controller': host, 'port': port, 'mode': 'client' if nas_client.AVAILABLE and found.get('mode') == 'client' else ''}
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        return None


def guide(signed):
    """Real addresses and ports for the instructions, and the state of each part for the quick check."""
    found = {'role': 'windows' if version.VERSION.endswith('-win') else 'nas', 'signed': signed, 'web': {'host': BIND, 'port': PORT}}
    if signed:
        with LOCK:
            found['web']['interfaces'] = [
                {'name': name, 'path': nas_web.interface_path(name)} for name in sorted(CHILDREN)]
        try:
            found.update(version=version.VERSION.replace('-win', ''), forwarding=wg_forward.enabled(), interfaces=scan())
        except (ValueError, OSError, subprocess.SubprocessError):
            traceback.print_exc()  # Into the agent log, so a scan that fails in the quick check is not silent.
            found.update(version=version.VERSION.replace('-win', ''), forwarding=None, interfaces=[], problem=True)
    return found


def add(form):
    with LOCK:
        data = store.manager()
        name = str(form.get('interface', ''))
        if name not in READER.interfaces():
            raise Invalid('Interface không còn trên máy Windows. Hãy quét lại.')
        if any(i['interface'] == name for i in data['instances']):
            raise Invalid('Interface này đã được quản lý.')
        taken = {i['port'] for i in data['instances']} | {PORT}
        text = str(form.get('port') or '').strip()
        if not text:
            port = suggest_port(taken)
        elif not text.isascii() or not text.isdigit() or not 1024 <= int(text) <= 65535:
            raise Invalid('Port phải là số từ 1024 đến 65535.')
        else:
            port = int(text)
            if port in taken or not port_free(port):
                raise Invalid('Port %d đang được dùng. Chọn port khác.' % port)
        data['instances'].append({'interface': name, 'port': port})
        write(data)
        start(name, port)
    if not opened(CHILDREN[name]):
        raise Invalid('Đã thêm %s nhưng trang chưa mở được. Xem file log.' % name)
    return {'port': port}


def opened(child):
    # Windows may take longer to start the first process.
    return child.ready.wait(25 if os.name == 'nt' else 10)


def restart_after_posts(name, child):
    """Let an interface finish its response before replacing its process."""
    def restart_child():
        while not STOPPING.is_set():
            with LOCK:
                if CHILDREN.get(name) is not child:
                    return
                with REQUESTS:
                    idle = not POSTS_IN_FLIGHT.get(name, 0)
                if idle:
                    CHILDREN.pop(name)
                    child.stop()
                    start(name, 0)
                    return
            with REQUESTS:
                REQUESTS.wait(1)
    threading.Thread(target=restart_child, daemon=True).start()


def remove(form):
    """Stop managing an interface. Its peers and its saved data stay."""
    with LOCK:
        data = store.manager()
        name = form.get('interface')
        if not any(i['interface'] == name for i in data['instances']):
            raise Invalid('Interface này chưa được quản lý.')
        data['instances'] = [i for i in data['instances'] if i['interface'] != name]
        data.get('legacy_web_ports', {}).pop(name, None)
        write(data)
        legacy_stop(name)
        child = CHILDREN.pop(name, None)
        if child:
            child.stop()
    print('[%s] Đã ngừng quản lý' % name, flush=True)
    return {'ok': True}


def make_room(name):
    """What a new tunnel calls right before it is made: the one it replaces goes away. Until then that one keeps working."""
    def free():
        if not name:
            return lambda: None
        with LOCK:
            data, path = store.manager(), wg_tunnel.saved(store.ROOT).get(name)
            if path is None:
                raise Invalid('Interface %s không do chương trình tạo nên không thay ở đây.' % name)
            content = keep.read_tunnel(path)
            old_port = data.get('legacy_web_ports', {}).get(name) if name in LEGACY else None
            legacy_stop(name)
            child = CHILDREN.pop(name, None)
            if child:
                child.stop()
            nas_client.stop(name)
            write(dict(data, legacy_web_ports={k: v for k, v in data.get('legacy_web_ports', {}).items() if k != name},
                       instances=[i for i in data['instances'] if i['interface'] != name], clients=[c for c in data.get('clients', []) if c != name]))
            READER.discovered_at = None

        def undo():
            with LOCK:
                if name not in wg_tunnel.saved(store.ROOT):
                    keep.write_tunnel(path, content)
                write(dict(store.manager(), instances=data['instances'], clients=data.get('clients', []),
                           legacy_web_ports=data.get('legacy_web_ports', {})))
                wg_tunnel.restore(store.ROOT)
                READER.discovered_at = None
                if child:
                    start(name, child.port)
                    if old_port:
                        legacy_start(name, old_port)
                elif name in data.get('clients', []):
                    nas_client.start(name)
            print('Chưa đổi được, %s chạy lại như cũ' % name, flush=True)
        try:
            wg_tunnel.delete(store.ROOT, name)
        except (OSError, ValueError, subprocess.SubprocessError):
            undo()
            raise
        print('Đã gỡ %s để tạo tunnel mới' % name, flush=True)
        return undo
    return free


def remember_client(name):
    with LOCK:
        data = store.manager()
        write(dict(data, clients=[c for c in data.get('clients', []) if c != name] + [name]))
        nas_client.start(name)


def client(form):
    """Switch the VPN of this computer on or off, or take it away."""
    name, action = str(form.get('interface') or ''), form.get('action')
    running = nas_client.RUNNING.get(name)
    if running is None or action not in ('on', 'off', 'remove', 'open', 'shut', 'route_add', 'route_remove', 'set_port', 'update', 'auto_on', 'auto_off'):
        raise Invalid('Không thấy kết nối này. Hãy tải lại trang.')
    try:
        if action in ('route_add', 'route_remove'):
            running.log(running.add_route(form.get('network', ''), form.get('key', '')) if action == 'route_add' else running.remove_route(form.get('network', '')))
            return {'ok': True}
        if action == 'set_port':
            running.log(running.set_listen_port(form.get('port', '')))
            return {'ok': True}
        if action == 'update':
            nas_update.client_start(running, running.log)
            return {'ok': True}
        if action in ('auto_on', 'auto_off'):
            nas_update.set_auto(action == 'auto_on')
            running.log('Đã %s tự cập nhật' % ('bật' if action == 'auto_on' else 'tắt'))
            return {'ok': True}
        if action in ('open', 'shut'):
            running.let_in(action == 'open')
            return {'ok': True}
        if action != 'remove':
            running.switch(action == 'on')
            return {'ok': True}
        with LOCK:
            nas_client.stop(name)
            wg_tunnel.delete(store.ROOT, name)
            if running.data.get('open'):
                nas_client.LET_IN(name, running.data['config']['network'], False)
            data = store.manager()
            write(dict(data, clients=[c for c in data.get('clients', []) if c != name]))
            nas_client.path_of(name).unlink(missing_ok=True)
            READER.discovered_at = None
    except ValueError as exc:
        raise Invalid(str(exc)) from None
    except wg_tunnel.Failed as exc:
        if name not in nas_client.RUNNING:
            nas_client.start(name)
        raise Invalid(str(exc)) from None
    print('Đã xóa kết nối client ' + name, flush=True)
    return {'ok': True}


def join(form):
    """Ask the VPS for a peer. The interface is made only after the approval there."""
    global JOIN
    try:
        host, port = nas_pair.address(form)
        old = str(form.get('replace') or '')
        if old and old not in wg_tunnel.saved(store.ROOT):
            raise Invalid('Interface %s không do chương trình tạo nên không thay ở đây.' % old)
        if form.get('mode') == 'client':
            if not nas_client.AVAILABLE:
                raise Invalid('Chế độ client chỉ có trên Windows.')
            with LOCK:
                wg_tunnel.check_kernel()
                if JOIN:
                    JOIN.cancelled.set()
                JOIN = nas_client.Join(host, port, remember_client, make_room(old))
                JOIN.start()
                return JOIN.view()
        listen, keepalive = wg_tunnel.checked(form.get('listen_port') or wg_tunnel.free_udp(), form.get('keepalive') or 2)
        if not wg_tunnel.udp_free(listen):
            raise Invalid('Port UDP %d đang có chương trình khác dùng trên máy Windows.' % listen)
        with LOCK:
            wg_tunnel.check_kernel()
            if JOIN:
                JOIN.cancelled.set()
            JOIN = nas_join.Join(host, port, lambda name: add({'interface': name})['port'], form.get('forward') is not False,
                                 listen, keepalive, free=make_room(old))
            JOIN.start()
            return JOIN.view()
    except ValueError as exc:
        raise Invalid(str(exc)) from None


def tune(form):
    """Listen port of an interface made here, and how often its agent sends to clients. The tunnel to the VPS keeps 25 s."""
    with LOCK:
        name = str(form.get('interface') or '')
        try:
            port, keepalive = wg_tunnel.checked(form.get('listen_port'), form.get('keepalive'))
            wg_tunnel.change_port(store.ROOT, name, port)
            if form.get('vps'):
                wg_tunnel.change_endpoint(store.ROOT, name, form['vps'])
        except wg_tunnel.Failed as exc:
            raise Invalid(str(exc)) from None
        if store.set_keepalive(store.ROOT / name / 'agent.db', keepalive) and name in CHILDREN:
            restart_after_posts(name, CHILDREN[name])
    print('[%s] Port UDP %d, keepalive tới client %d giây%s' % (name, port, keepalive, ', địa chỉ VPS ' + str(form['vps']) if form.get('vps') else ''), flush=True)
    return {'ok': True}


def tunnel(name):
    """What tune() changes, or None for an interface that was made elsewhere."""
    path = wg_tunnel.saved(store.ROOT).get(name)
    return path and {'listen_port': wg_tunnel.listen_port(path), 'vps': wg_tunnel.endpoint(path), 'keepalive': store.keepalive(store.ROOT / name / 'agent.db')}


def relay(form):
    """Let devices reach each other through this machine, or stop it."""
    name, on = str(form.get('interface') or ''), form.get('on')
    if not isinstance(on, bool):
        raise Invalid('Yêu cầu không nói bật hay tắt nên chưa làm gì.')
    with LOCK:
        try:
            wg_tunnel.set_relay(store.ROOT, name, on)
        except wg_tunnel.Failed as exc:
            raise Invalid(str(exc)) from None
    print('[%s] %s các máy trong VPN kết nối với nhau qua máy này' % (name, 'THÀNH CÔNG: đã cho' if on else 'Đã ngừng cho'), flush=True)
    return {'ok': True}


def retire(form):
    """The old tunnel after a move to another Controller: off, with its old agent, until it is switched on again."""
    name = str(form.get('interface') or '')
    with LOCK:
        data, own = store.manager(), wg_tunnel.saved(store.ROOT)
        if name in own or any(i['interface'] == name for i in data['instances']) or name not in READER.interfaces():
            raise Invalid('Chỉ tắt được tunnel cũ mà trang này không quản lý.')
        if not any(i['interface'] in own and healthcheck.healthy(store.ROOT / i['interface']) for i in data['instances']):
            raise Invalid('Chưa có interface mới nào đang đồng bộ tốt. Hoàn tất kết nối với Controller mới trước.')
        old = win_legacy.for_interface(name) or {}
        if old.get('active') and not old.get('task'):
            raise Invalid('Agent cũ đang chạy bằng tay. Hãy đóng nó trước.')
        if old.get('active') and not win_legacy.stop(old):
            raise Invalid('Agent cũ chưa dừng hẳn. Đợi một phút rồi thử lại.')
        # Remembered first, so that it can be undone whatever happens next.
        write(dict(data, retired=[r for r in data.get('retired', []) if r['interface'] != name] + [{'interface': name, 'task': old.get('task', '') if old.get('active') else ''}]))
        if not win.switch_off(name):
            raise Invalid('Tunnel %s chưa tắt được. Hãy tắt nó trong ứng dụng WireGuard.' % name)
        READER.discovered_at = None
    print('Đã tắt tunnel cũ %s' % name, flush=True)
    return {'ok': True}


def bring_back(form):
    name = str(form.get('interface') or '')
    with LOCK:
        data = store.manager()
        item = next((r for r in data.get('retired', []) if r['interface'] == name), None)
        if item is None:
            raise Invalid('Tunnel này không do trang này tắt.')
        if not win.switch_on(name):
            raise Invalid('Tunnel %s chưa bật lại được. Hãy bật nó trong ứng dụng WireGuard.' % name)
        if item['task']:
            win_legacy.start(item['task'])
        write(dict(data, retired=[r for r in data['retired'] if r['interface'] != name]))
        READER.discovered_at = None
    print('Đã bật lại tunnel cũ %s' % name, flush=True)
    return {'ok': True}


def delete_interface(form):
    """Only interfaces this program made, and only when no agent uses them."""
    with LOCK:
        name = str(form.get('interface') or '')
        if any(i['interface'] == name for i in store.manager()['instances']) or name in nas_client.names():
            raise Invalid('Hãy bấm Ngừng quản lý trước khi xóa interface.')
        try:
            wg_tunnel.delete(store.ROOT, name)
        except wg_tunnel.Failed as exc:
            raise Invalid(str(exc)) from None
        READER.discovered_at = None
    print('Đã xóa interface ' + name, flush=True)
    return {'ok': True}


def firewall_text(found):
    effect = [text for key, text in (('forward', 'không vào được mạng LAN và Internet qua máy Windows'),
                                     ('input', 'không dùng được DNS và dịch vụ trên chính máy Windows')) if found[key]]
    return 'Tường lửa của máy Windows đang chặn dải %s: thiết bị %s.' % (found['network'], ', '.join(effect))


def watch_firewall(before={}):
    """One line in the log when it starts and one when it ends."""
    for name in wg_tunnel.saved(store.ROOT):
        found = wg_tunnel.refused(store.ROOT, name)
        if found != before.get(name):
            print('[%s] %s' % (name, firewall_text(found) + ' Hãy cho phép dải này trong Windows.' if found else
                               'Tường lửa của máy Windows không còn chặn thiết bị.'), flush=True)
            before[name] = found
    for name, path in wg_tunnel.saved(store.ROOT).items():
        shut = udp_closed(path)
        if shut != before.get(name + ' udp', False):
            port = wg_tunnel.listen_port(path)
            print('[%s] %s' % (name, 'CẢNH BÁO: tường lửa của máy Windows đang chặn UDP %d. Thiết bị vẫn có thể vào nhờ punch, nhưng nên mở: trong Windows thêm quy tắc Cho phép cho UDP %d' % (port, port)
                               if shut else 'Tường lửa của máy Windows đã mở port UDP %d.' % port), flush=True)
            before[name + ' udp'] = shut


def restore(said=set()):
    """Interfaces made here are gone after a reboot of the máy Windows."""
    def told(names):
        for name in names:
            print('Đã tạo lại interface ' + name, flush=True)
            READER.discovered_at = None
    try:
        told(wg_tunnel.restore(store.ROOT, nas_client.off()))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        told(getattr(exc, 'made', ()))
        text = str(exc) if isinstance(exc, wg_tunnel.Failed) else type(exc).__name__
        if text not in said:
            said.add(text)
            print('Không tạo lại được interface: ' + text, flush=True)
    try:
        watch_firewall()
    except (OSError, ValueError, subprocess.SubprocessError):
        pass


def remote_desktop(form):
    """The person who uses this computer lets the devices of the VPN control it, or no longer."""
    on = form.get('on') is True
    if on and form.get('agree') is not True:
        raise Invalid('Hãy đọc cảnh báo rồi xác nhận trước khi bật.')
    with LOCK:
        try:
            nas_rdp.switch(on)
        except ValueError as exc:
            raise Invalid(str(exc)) from None
    nas_client.hurry()
    return {'rdp': nas_rdp.view()}


nas_client.RDP = nas_rdp.report


def keep_remote_desktop(again=False, said=set()):
    try:
        with LOCK:
            nas_rdp.keep_up(again)
        said.clear()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        if str(exc) not in said:
            said.add(str(exc))
            print('LỖI: không giữ được cài đặt Remote Desktop: %s' % exc, flush=True)


ACTIONS = {'/api/rdp': remote_desktop, '/api/add': add, '/api/remove': remove, '/api/join': join, '/api/delete-interface': delete_interface, '/api/tune': tune, '/api/client': client, '/api/relay': relay, '/api/retire': retire, '/api/bring-back': bring_back}


DONE = {'/api/rdp': 'đổi Remote Desktop', '/api/add': 'quản lý interface', '/api/remove': 'ngừng quản lý', '/api/join': 'gửi yêu cầu vào VPS', '/api/delete-interface': 'xóa interface', '/api/tune': 'lưu port, keepalive, địa chỉ VPS', '/api/client': 'đổi kết nối client', '/api/relay': 'đổi việc nối các máy',
        '/api/retire': 'tắt tunnel cũ', '/api/bring-back': 'bật lại tunnel cũ', '/api/account': 'tạo tài khoản', '/api/login': 'đăng nhập', '/api/password': 'đổi mật khẩu', '/api/two-factor': 'đổi đăng nhập hai lớp', '/api/help': 'gửi yêu cầu hỗ trợ', '/api/suite/mode': 'đổi chế độ',
        '/api/suite/clean': 'dọn dữ liệu cũ'}
FIELDS = (('interface', ''), ('action', ''), ('controller', 'VPS'), ('port', 'port'), ('mode', 'chế độ'), ('replace', 'thay cho'), ('listen_port', 'UDP'), ('keepalive', 'keepalive'), ('vps', 'VPS'))


def detail(form):
    return ' · '.join((word + ' ' + str(form[k])[:80]).strip() for k, word in FIELDS if form.get(k) not in (None, ''))


def good_password(password):
    if not 10 <= len(password) <= 128 or not password.isascii() or not password.isprintable():
        raise Invalid('Mật khẩu phải từ 10 đến 128 ký tự, không dấu.')


PHONE = {'secret': '', 'step': 0, 'wrong': 0, 'until': 0}  # The step of the last code of this secret, so that it counts once, and the wrong ones.
PENDING = {}  # The secret that is shown now, until a code proves that the phone has it.


def second(secret, given):
    """The code of the authenticator app, after the password was right."""
    with LOCK:
        if not str(given or '').strip():
            raise NeedCode('Nhập mã 6 số trong ứng dụng xác thực trên điện thoại.')
        if PHONE['until'] < time.monotonic():
            PHONE['wrong'] = 0
        if PHONE['secret'] != secret:  # Another phone: its codes are new, also in the same half minute.
            PHONE.update(secret=secret, step=0)
        if PHONE['wrong'] >= 5:
            raise NeedCode('Sai mã quá nhiều lần. Hãy thử lại sau 5 phút.')
        step = totp.matching(secret, given, PHONE['step'])
        if not step:
            PHONE.update(wrong=PHONE['wrong'] + 1, until=time.monotonic() + 300)
            raise NeedCode('Mã 6 số không đúng hoặc đã dùng rồi. Đợi mã mới rồi nhập lại.')
        PHONE.update(step=step, wrong=0)


def show_secret(auth):
    """The secret for a phone, the same one until it is used or fifteen minutes are over."""
    if not PENDING or PENDING['until'] < time.monotonic():
        PENDING.update(secret=totp.new_secret(), until=time.monotonic() + 900)
    side, path = qr.path(totp.address(PENDING['secret'], auth['username'], BIND, 'WG Agent'))
    return {'secret': PENDING['secret'], 'qr': {'side': side, 'path': path}}


def prove(code):
    """The phone has the secret: from now on it is asked for."""
    if not PENDING or PENDING['until'] < time.monotonic():
        raise Invalid('Mã QR đã hết hạn. Hãy làm lại từ đầu.')
    second(PENDING['secret'], code)
    data = store.manager()
    write(dict(data, auth=dict(data['auth'], totp=PENDING['secret'], totp_since=int(time.time()))))
    PENDING.clear()
    nas_client.hurry()


def sign_in(form, source):
    with LOCK:
        check_password(str(form.get('username', '')), str(form.get('password', '')), source)
        auth = store.manager()['auth']
        if auth.get('totp'):
            second(auth['totp'], form.get('code'))
        elif store.otp_required():
            if not form.get('code'):
                raise SetUp(show_secret(auth))
            prove(form['code'])
            suite.tell('bật đăng nhập hai lớp theo yêu cầu của Controller')


def ask_help(form):
    """Ask the administrator of the Controller for a new password, or hear what became of that."""
    with LOCK:
        if form.get('id'):
            return {'state': nas_password.answered(form['id'])}
        if not (store.manager() or {}).get('instances') and not nas_client.names():
            raise Invalid('Máy này chưa kết nối với Controller nào. Hãy dùng lệnh lấy lại mật khẩu trong trang Hướng dẫn.')
        new = not nas_password.asked()
        request = nas_password.ask()
    if new:
        suite.tell('gửi yêu cầu đặt lại mật khẩu lên Controller, mã ' + request['code'])
        nas_client.hurry()
    return dict(request, state='waiting')


def two_factor(form, source):
    """start: show a new secret; on: use it; off: password and code."""
    action = form.get('action')
    with LOCK:
        data = store.manager()
        auth = data['auth']
        if action in ('start', 'off'):
            check_password(auth['username'], str(form.get('password') or ''), source)
        if action == 'start':
            if auth.get('totp'):
                raise Invalid('Đăng nhập hai lớp đang bật rồi.')
            return show_secret(auth)
        if action == 'on':
            prove(form.get('code'))
        elif action == 'off':
            if store.otp_required():
                raise Invalid('Controller đang yêu cầu đăng nhập hai lớp cho mọi agent nên không tắt ở đây được.')
            if auth.get('totp'):
                second(auth['totp'], form.get('code'))
            write(dict(data, auth=nas_password.without_codes(auth)))
        else:
            raise Invalid('Yêu cầu không hợp lệ.')
    suite.tell('%s đăng nhập hai lớp' % ('bật' if action == 'on' else 'tắt'))
    nas_client.hurry()
    return {'two_factor': action == 'on'}


def check_password(username, password, source):
    try:
        if not store.Login(store.manager()['auth']).check(username, password, source):
            raise Invalid('Tên đăng nhập hoặc mật khẩu không đúng.')
    except store.TooMany as exc:
        raise Invalid(str(exc)) from None


def change_password(form, source):
    """Needs the present password, also from someone who is signed in. Every browser has to sign in again."""
    with LOCK:
        data, password = store.manager(), str(form.get('password') or '')
        check_password(data['auth']['username'], str(form.get('old') or ''), source)
        good_password(password)
        kept = {k: v for k, v in data['auth'].items() if k in ('totp', 'totp_since')}
        write(dict(data, auth=dict(store.hash_login(data['auth']['username'], password), **kept), password_at=int(time.time())))
    nas_client.hurry()


def create_account(form):
    global FAILURES
    with LOCK:
        if store.manager() is not None:
            raise Invalid('Tài khoản đã được tạo. Hãy đăng nhập.')
        if not hmac.compare_digest(str(form.get('code', '')).strip().encode(), CODE.encode()):
            FAILURES += 1
            if FAILURES >= 10:
                new_code()
                raise Invalid('Sai mã quá nhiều lần. Mã mới đã được in ra log.')
            raise Invalid('Mã không đúng. Lấy mã mới nhất trong file log.')
        username, password = str(form.get('username', '')).strip(), str(form.get('password') or '')
        if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,40}', username):
            raise Invalid('Tên đăng nhập chỉ gồm chữ, số và các dấu _ . @ -')
        good_password(password)
        write({'auth': store.hash_login(username, password), 'instances': [], 'legacy_web_ports': {}})


class Handler(BaseHTTPRequestHandler):
    timeout = 20

    def log_message(self, *args):
        pass

    def reply(self, code, body, kind='application/json', headers=()):
        body = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        for name, value in (('Content-Type', kind + '; charset=utf-8'), ('Content-Length', str(len(body))),
                            ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff'),
                            ('X-Frame-Options', 'DENY'), ('Referrer-Policy', 'no-referrer'), *headers):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def html(self, content):
        nonce = secrets.token_urlsafe(16)
        policy = ("default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; img-src data:; "
                  "script-src 'nonce-%s'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" % nonce)
        self.reply(200, content.replace(b'__NONCE__', nonce.encode()), 'text/html',
                   [('Content-Security-Policy', policy)])

    def cookie(self):
        return nas_web.session_headers(self, store.COOKIE, store.new_session(SESSION))

    def signed_in(self):
        return store.manager() is not None and store.session_ok(self.headers.get('Cookie', ''), SESSION)

    def route(self):
        raw = self.path
        clean = raw.partition('?')[0]
        target = nas_web.target(raw, CHILDREN) if clean.startswith('/agent/i/') else None
        target_path = target[1].partition('?')[0] if target else ''
        prefixed_tail = clean[len('/agent/i/'):].partition('/')[2] if clean.startswith('/agent/i/') else ''
        api = (clean.startswith('/agent/api/') or
               (target_path.startswith('/api/') or target_path.startswith('/settings/') or
                prefixed_tail.startswith('api/') or prefixed_tail.startswith('settings/')) or
               clean in ('/settings/controller', '/settings/routes') or
               clean.startswith('/settings/machine/'))
        if self.command == 'POST' and api:
            now = time.monotonic()
            key = (nas_web.visitor(self), clean)
            with RATE_LOCK:
                hits = [stamp for stamp in RATE.get(key, ()) if stamp > now - 60]
                if len(hits) >= 30:
                    retry = max(1, int(hits[0] + 60 - now))
                    self.reply(429, {'error': 'Quá nhiều yêu cầu. Hãy thử lại sau.'}, headers=[('Retry-After', str(retry))])
                    return False
                hits.append(now)
                RATE[key] = hits
        if self.command not in ('GET', 'POST'):
            if api:
                self.reply(405, {'error': 'Phương thức HTTP không được hỗ trợ.'}, headers=[('Allow', 'GET, POST')])
            else:
                self.send_error(405)
            return False
        if not nas_web.host_allowed(self):
            if api:
                self.reply(403, {'error': 'Tên miền không được phép. Kiểm tra WEB_HOSTS.'})
            else:
                self.send_error(403)
            return False
        relay = raw == '/api/sync-relay-v1' and self.command == 'POST'
        if self.command == 'POST' and not relay and not nas_web.origin_allowed(self):
            if api:
                self.reply(403, {'error': 'Origin không được tin cậy. Dùng WEB_BIND=127.0.0.1 với upstream Tunnel 127.0.0.1:WEB_PORT, hoặc khai địa chỉ cloudflared trong WEB_TRUSTED_PROXIES.'})
            else:
                self.send_error(403)
            return False
        if raw.partition('?')[0].startswith('/agent/i/'):
            with LOCK:
                match = target
                child = CHILDREN.get(match[0]) if match else None
            if child and not child.port:
                child.ready.wait(25 if os.name == 'nt' else 10)
            with LOCK:
                child = CHILDREN.get(match[0]) if match else None
                port = child.port if child else None
                track = bool(port and self.command == 'POST')
                if track:
                    with REQUESTS:
                        POSTS_IN_FLIGHT[match[0]] = POSTS_IN_FLIGHT.get(match[0], 0) + 1
            if not port:
                if api:
                    self.reply(503 if child else 404,
                               {'error': 'Interface chưa sẵn sàng.' if child else 'Không tìm thấy interface hoặc API.'})
                else:
                    self.send_error(503 if child else 404)
            else:
                try:
                    nas_web.forward(self, port, match[1])
                finally:
                    if track:
                        with REQUESTS:
                            POSTS_IN_FLIGHT[match[0]] -= 1
                            if not POSTS_IN_FLIGHT[match[0]]:
                                del POSTS_IN_FLIGHT[match[0]]
                            REQUESTS.notify_all()
            return False
        if raw.partition('?')[0] == '/api/sync-relay-v1' and self.command == 'POST':
            self.relay_request()
            return False
        if self.command == 'GET' and raw.partition('?')[0] in ('/', '/agent'):
            self.reply(303, b'', headers=[('Location', '/agent/')])
            return False
        path = nas_web.manager_path(raw)
        if path is None:
            if api:
                self.reply(404, {'error': 'Không tìm thấy API.'})
            else:
                self.send_error(404)
            return False
        self.path = path
        return True

    def relay_request(self):
        import sync_relay_frame as wire
        size = self.headers.get('Content-Length', '0')
        if self.headers.get('Transfer-Encoding') or not size.isdigit() or not 0 < int(size) <= 2 + wire.MAX_TICKET + wire.MAX_FRAME:
            return self.send_error(400)
        self.connection.settimeout(40)
        body = self.rfile.read(int(size))
        node = nas_web.relay_target(body) if len(body) == int(size) else None
        with LOCK:
            children = list(CHILDREN.items())
        for name, child in children:
            if getattr(self.server, 'interface', None) not in (None, name):
                continue
            config = store.saved_config(store.ROOT / name / 'agent.db') if node else None
            if config and config.get('wg_ip') == node:
                return nas_web.forward(self, child.port, '/api/sync-relay-v1', body)
        self.send_error(403)

    def do_GET(self):
        if not self.route():
            return
        path = self.path.partition('?')[0]
        if path in ('/', '/install'):
            return self.html((HERE / 'nas_manager.html').read_bytes())
        if path == '/guide':
            return self.html(suite.shared('guide.html').replace(
                b'src="/guide.js"', b'data-api="/agent/api/guide" src="/guide.js"'))
        if path == '/guide.js':
            return self.reply(200, suite.shared('guide.js'), 'application/javascript')
        if path == '/api/guide':
            return self.reply(200, guide(self.signed_in()))
        if path == '/settings.js':
            return self.reply(200, (HERE / 'nas_settings.js').read_bytes(), 'application/javascript')
        if path == '/api/settings':
            if not self.signed_in():
                return self.reply(401, {'error': 'Hãy đăng nhập lại.'})
            return self.reply(200, {'two_factor': bool(store.manager()['auth'].get('totp')), 'otp_required': store.otp_required(), 'rdp': nas_rdp.view(), 'tunnel': tunnel(parse_qs(self.path.partition('?')[2]).get('interface', [''])[0])})
        if path == '/suite.js':
            return self.reply(200, suite.script(), 'application/javascript')
        if path == '/api/suite':
            return self.reply(200, suite.status()) if self.signed_in() else self.reply(401, {'error': 'Hãy đăng nhập lại.'})
        if path == '/ready':
            return self.reply(200, {'phase': 'manager'})
        if path == '/api/join':
            if not self.signed_in():
                return self.reply(401, {'error': 'Hãy đăng nhập lại.'})
            return self.reply(200, JOIN.view() if JOIN else {'state': 'idle'})
        if path == '/api/flow':
            return flow.stream(self, nas_client.flow) if self.signed_in() else self.reply(401, {'error': 'Hãy đăng nhập lại.'})
        if path == '/api/interfaces':
            if not self.signed_in():
                return self.reply(200, {'step': 'account' if store.manager() is None else 'login', 'web_port': PORT})
            try:
                with LOCK:
                    taken = {i['port'] for i in store.manager()['instances']} | {PORT}
                    return self.reply(200, {'step': 'interfaces', 'retired': [r['interface'] for r in store.manager().get('retired', [])], 'two_factor': bool(store.manager()['auth'].get('totp')), 'otp_required': store.otp_required(), 'version': version.VERSION.replace('-win', ''), 'suggested': suggested(), 'client_mode': nas_client.AVAILABLE, 'interfaces': scan(), 'port': suggest_port(taken), 'udp_port': suggest_udp(), 'forwarding': wg_forward.enabled()})
            except (Invalid, ValueError, OSError, subprocess.SubprocessError) as exc:
                return self.reply(500, {'error': scan_problem(exc)})
        self.reply(404, {'error': 'Không tìm thấy'})

    def do_POST(self):
        if not self.route():
            return
        # A custom header cannot be sent by a form or another site without a CORS preflight; a browser that marks the
        # request cross-site is refused outright as well. Both on top of the SameSite=Strict cookie.
        if self.headers.get('Sec-Fetch-Site') == 'cross-site' or self.headers.get('X-Setup') != '1':
            return self.reply(403, {'error': 'Yêu cầu không hợp lệ'})
        size = self.headers.get('Content-Length', '0')
        if not size.isdigit() or int(size) > 4096:
            return self.reply(413, {'error': 'Dữ liệu quá lớn'})
        form = {}
        try:
            form = json.loads(self.rfile.read(int(size)) or b'{}')
            if not isinstance(form, dict):
                raise Invalid('Dữ liệu không hợp lệ')
            form = {k: v for k, v in form.items() if v is not None}  # Empty is the same as left out.
            for name, value in form.items():
                if not isinstance(value, (str, int, bool)) or name in ('username', 'password', 'old', 'code') and not isinstance(value, str):
                    raise Invalid('Dữ liệu không hợp lệ ở mục “%s”.' % name[:30])
            if self.path == '/api/account':
                create_account(form)
                suite.tell(DONE[self.path])
                return self.reply(200, {'ok': True}, headers=self.cookie())
            if self.path == '/api/login':
                if store.manager() is None:
                    raise Invalid('Chưa có tài khoản. Hãy tải lại trang.')
                sign_in(form, self.client_address[0])
                return self.reply(200, {'ok': True}, headers=self.cookie())
            if self.path == '/api/help':  # For somebody who cannot sign in.
                return self.reply(200, ask_help(form))
            if not self.signed_in():
                return self.reply(401, {'error': 'Hãy đăng nhập lại.'})
            if self.path == '/api/password':
                change_password(form, self.client_address[0])
                suite.tell(DONE[self.path])
                return self.reply(200, {'ok': True}, headers=self.cookie())
            if self.path == '/api/two-factor':
                return self.reply(200, two_factor(form, self.client_address[0]))
            if self.path == '/api/logout':
                store.revoke_sessions()
                return self.reply(200, {'ok': True}, headers=nas_web.session_headers(self, store.COOKIE))
            if self.path in suite.ACTIONS:
                result = suite.ACTIONS[self.path](form)
                suite.tell(DONE.get(self.path, self.path), detail(form))
                self.reply(200, result)
                if result.get('restart'):
                    print('Khởi động lại để đổi bản', flush=True)
                    STOPPING.set()
                return None
            if self.path in ACTIONS:
                result = ACTIONS[self.path](form)
                suite.tell(DONE.get(self.path, self.path), detail(form))
                return self.reply(200, result)
            self.reply(404, {'error': 'Không tìm thấy'})
        except (Invalid, suite.Refused) as exc:
            suite.tell(DONE.get(self.path, self.path), detail(form) if isinstance(form, dict) else '', exc)
            self.reply(400, {'error': str(exc), **getattr(exc, 'more', {})})
        except ValueError:
            self.reply(400, {'error': 'Dữ liệu không hợp lệ'})
        except Exception as exc:
            print('Lỗi trang quản lý:', type(exc).__name__, flush=True)
            self.reply(500, {'error': 'Không lưu được (%s). Kiểm tra quyền ghi thư mục state.' % type(exc).__name__})


class LegacyHandler(Handler):
    """Opt-in transition listener. Relay bodies are forwarded unchanged."""
    def route(self):
        if not nas_web.host_allowed(self):
            self.send_error(403)
            return False
        name = self.server.interface
        with LOCK:
            managed = name in CHILDREN
        if not managed:
            self.send_error(404)
        elif self.command == 'POST' and self.path == '/api/sync-relay-v1':
            self.relay_request()
        elif self.command == 'GET':
            if self.path.partition('?')[0] == '/guide':
                location = '/guide'
            else:
                location = nas_web.interface_path(name) + self.path.lstrip('/')
                if not nas_web.target(location, {name}):
                    self.send_error(404)
                    return False
            self.reply(303, b'', headers=[('Location', location)])
        else:
            self.send_error(410)
        return False


def legacy_start(name, port):
    # One transition release only. Never create a listener without explicit opt-in.
    if (nas_web.setting('WEB_LEGACY_PORTS') != '1' or version.number(version.VERSION) > 145 or
            not port or port == PORT or name in LEGACY):
        return
    try:
        server = suite.WebServer((BIND, port), LegacyHandler)
    except OSError:
        print('[%s] Không mở được cổng chuyển tiếp cũ.' % name, flush=True)
        return
    server.interface = name
    LEGACY[name] = server
    threading.Thread(target=server.serve_forever, daemon=True).start()


def legacy_stop(name):
    server = LEGACY.pop(name, None)
    if server:
        server.shutdown()
        server.server_close()


def serve():
    try:
        probe = store.ROOT / '.write-test'
        probe.touch()
        probe.unlink()
    except OSError as exc:
        raise SystemExit('Không ghi được thư mục /state: ' + type(exc).__name__)
    server = suite.WebServer((BIND, PORT), Handler)
    data = store.manager()
    if data is None:
        new_code()
    elif 'legacy_web_ports' not in data:
        # Freeze the old ports at migration; new interfaces never get public listeners.
        data = dict(data, legacy_web_ports={i['interface']: i['port'] for i in data.get('instances', ())})
        write(data)
    threading.Thread(target=server.serve_forever, daemon=True).start()  # First, so the page opens even when a tunnel cannot start.
    print('ĐÃ CÀI/CHẠY: agent bản %s. Trang quản lý ở http://%s:%d — mở lại trang (F5) để thấy bản mới.'
          % (version.VERSION.replace('-win', ''), BIND, PORT), flush=True)
    for name in nas_client.names():
        try:
            nas_client.start(name)
        except (OSError, ValueError, KeyError) as exc:
            print('[%s] Không đọc được cài đặt client: %s' % (name, exc), flush=True)
    restore()
    for item in (data or {}).get('instances', ()):
        start(item['interface'], item['port'])
        old_port = data.get('legacy_web_ports', {}).get(item['interface'])
        if old_port == item['port']:
            legacy_start(item['interface'], old_port)
    return server


if __name__ == '__main__':
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: STOPPING.set())
    page = serve()
    waited = 0
    while not STOPPING.wait(1):
        waited += 1
        try:
            with LOCK:
                if nas_password.take(write):
                    print('THÀNH CÔNG: đã đặt lại mật khẩu trang này theo yêu cầu của Controller, đăng nhập hai lớp đã tắt', flush=True)
                    nas_client.hurry()
                if nas_password.switch_off(write):
                    print('THÀNH CÔNG: đã tắt đăng nhập hai lớp theo yêu cầu của Controller', flush=True)
                    nas_client.hurry()
        except (OSError, ValueError, KeyError) as exc:
            if waited % 60 == 1:
                print('LỖI: chưa làm được yêu cầu của Controller về đăng nhập: ' + type(exc).__name__, flush=True)
        if waited % 10 == 0:
            restore()
            keep_remote_desktop(waited == 10)
        if waited % 300 == 0 and store.manager() is None:
            show_code()  # Log viewers that open late or drop the first lines still show it.
    for name in list(nas_client.RUNNING):
        nas_client.RUNNING[name].stop()
    stoppers = [threading.Thread(target=child.stop) for child in list(CHILDREN.values())]
    for thread in stoppers:
        thread.start()
    for thread in stoppers:
        thread.join(9)
    for name in list(LEGACY):
        legacy_stop(name)
    page.shutdown()
    page.server_close()
    suite.relaunch()
