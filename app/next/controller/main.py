"""Starts first: the web page. It scans, installs, then runs the Controller and the sync process."""
import base64
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import closing
import functools
import gzip
import hashlib
import hmac
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback

import admin_api
import link_presence
import agent_enroll
import care
import connection_code
import daily_backup
import device_limit
import diagnose
import gateway_address
import gateway_host
import gateway_port
import host
import identities
import latest
import mover
import old_state
from modules import gateway_db, route_web, peer_checks_api
from modules.agent_registration import sign_request
import peer_issue
import peer_removal
import peer_share
import flow
import qr
import settings
import suite
from settings import Invalid
import tls
import totp
import traffic
import version
import wake
import agent_backup
import agent_password
import wg_forward
import wg_tunnel
import windows_package
from wgenv import DATA, DB, RUNTIME, STATE

HERE = Path(__file__).resolve().parent
FIXED_PORT = os.environ.get('VPS_WEB_PORT', '').strip()
START_PUBLIC = os.environ.get('VPS_WEB_BIND', '127.0.0.1').strip() == '0.0.0.0'
# Domains from the stack; they work before the installation and need no entry on the web page.
STACK_HOSTS = {h for h in re.split(r'[\s,;]+', os.environ.get('VPS_WEB_HOSTS', '').strip().lower()) if h}
TRUSTED = set()  # The domain on which the setup code was entered.
IMPORT = STATE / 'import' / 'gateway.db'
LOCK = threading.RLock()
STOPPING = threading.Event()
CHILDREN = {}
BACKED = {}  # When a backup was made last, until the restart: asked for before everything is deleted.
PEER_DNS = '1.1.1.1'  # Suggested for clients that connect to the NAS, until another one is used.
CODE, FAILURES = '', 0
WEB = {}  # port, public, allow, hosts, tls, fingerprint of the running web page


def config():
    """Settings of a finished installation, or None."""
    data = settings.read('settings.json')
    return data if data and data.get('interface') else None


def web_settings():
    return (settings.read('settings.json') or {}).get('web') or {'public': START_PUBLIC, 'allow': [], 'hosts': []}


def new_code():
    global CODE, FAILURES
    CODE, FAILURES = '%08d' % secrets.randbelow(10 ** 8), 0
    show_code()


def show_code():
    print('MÃ CÀI ĐẶT: ' + CODE, flush=True)
    if WEB.get('port'):  # The page shows a command that looks for this link.
        print('Hoặc mở thẳng (qua SSH tunnel): http://127.0.0.1:%d/#ma=%s' % (WEB['port'], CODE), flush=True)


def repeat_code():
    """Log viewers that open late or drop the first lines still show it."""
    while not STOPPING.wait(300) and settings.read('settings.json') is None:
        show_code()


# --- Processes ------------------------------------------------------------

def environment(data, **extra):
    return dict(os.environ, WG_STATE_DIR=str(STATE), WG_RUNTIME_DIR=str(RUNTIME), WG_INTERFACE=data['interface'],
                WG_NETWORK=data['network'], WG_SYNC_PORT=str(data['port']), WG_AGENT_REGISTRATION_KEY=data['key'],
                WG_SYNC_STATS='1', WG_SYNC_STATUS_FILE=str(DATA / 'controller-sync-status.json'),
                WG_AGENT_ACK_FILE=str(DATA / 'controller-agent-acks.json'), PYTHONIOENCODING='utf-8', **extra)


class Child(threading.Thread):
    def __init__(self, label, script, env):
        super().__init__(daemon=True)
        self.label, self.script, self.env, self.process = label, script, env, None
        self.stopping, self.lock = threading.Event(), threading.Lock()

    def run(self):
        delay = 2
        while not self.stopping.is_set():
            started = time.monotonic()
            with self.lock:
                if self.stopping.is_set():
                    return
                self.process = subprocess.Popen([sys.executable, '-B', '-u', str(HERE / self.script)], env=self.env,
                                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding='utf-8', errors='replace')
            for line in self.process.stdout:
                print('[%s] %s' % (self.label, line.rstrip()), flush=True)
            code = self.process.wait()
            if self.stopping.is_set():
                return
            delay = 2 if time.monotonic() - started > 60 else min(60, delay * 2)
            print('[%s] Tiến trình dừng (mã %s), chạy lại sau %d giây' % (self.label, code, delay), flush=True)
            self.stopping.wait(delay)

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def stop(self):
        with self.lock:
            self.stopping.set()
            if self.alive():
                self.process.terminate()
        self.join(8)
        if self.alive():
            self.process.kill()


def start_children(data, only=''):
    stop_children()
    admin_api.NETWORK = ipaddress.ip_network(data['network'])
    os.environ['WG_NETWORK'] = data['network']
    for label, script in (('controller', 'controller_server.py'), ('sync', 'wg_sync.py')):
        if only not in ('', label):
            continue
        CHILDREN[label] = Child(label, script, environment(data))
        CHILDREN[label].start()


def stop_children():
    children = [CHILDREN.pop(k) for k in list(CHILDREN)]
    stoppers = [threading.Thread(target=c.stop) for c in children]
    for t in stoppers:
        t.start()
    for t in stoppers:
        t.join(10)


def ask(port, request):
    with socket.create_connection(('127.0.0.1', port), 3) as s:
        s.settimeout(5)
        s.sendall(json.dumps(request).encode() + b'\n')
        data = b''
        while b'\n' not in data:
            part = s.recv(65536)
            if not part:
                break
            data += part
    return json.loads(data)


def speaks(port, key, network):
    """A sealed request from an unknown machine must be understood and refused for that reason only (from 126 the
    registration is encrypted, so a wrong key fails earlier, at decryption)."""
    import pairing_crypto
    request = {'cmd': 'agent_register_v2', 'role': 'gateway', 'wg_ip': str(ipaddress.ip_network(network)[1]),
               'public_key': 'A' * 43 + '=', 'peers': [], 'timestamp': int(time.time()), 'nonce': secrets.token_hex(16)}
    request['signature'] = sign_request(request, key)
    reply = ask(port, pairing_crypto.sync_seal(key, request['public_key'], request))
    if reply.get('enc'):
        try:
            reply = pairing_crypto.sync_open(key, request['public_key'], reply)
        except ValueError:
            return False
    return 'pre-provisioned' in str(reply.get('message'))


def answers(port):
    """The running Controller is reachable. Unsigned, so it never appears as an agent."""
    return ask(port, {'cmd': 'ready'}).get('message') == 'unsupported command'


def wait_for(test, *args):
    end = time.monotonic() + 12
    while time.monotonic() < end:
        try:
            return test(*args)
        except (OSError, ValueError):
            time.sleep(0.2)
    return False


# --- Installation ---------------------------------------------------------

def scan():
    try:
        wg_tunnel.restore(STATE)  # Made before the installation was finished, then the VPS restarted.
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    address, public = host.public_address()
    try:
        found, error = host.interfaces(), ''
    except (OSError, subprocess.SubprocessError):
        found, error = [], ('Không đọc được WireGuard. Container cần mạng host và quyền NET_ADMIN; '
                            'VPS kiểu OpenVZ/LXC có thể không hỗ trợ.')
    port = next((p for p in range(9555, 9655) if host.port_free(p)), 0)
    own, gone = wg_tunnel.saved(STATE), moved_keys()
    for row in found:
        row['moved'] = gone.get(row['public_key'], '')
        row['own'] = row['interface'] in own
        row['rules'] = wg_tunnel.rules_complete(STATE, row['interface']) if row['own'] else None
    udp = next((p for p in range(51820, 51920) if host.udp_free(p)), 0)
    try:
        new = wg_tunnel.suggest(STATE)
    except (OSError, ValueError, subprocess.SubprocessError):
        new = {'name': 'wgs0', 'address': '10.66.0.1/24'}
    return {'interfaces': found, 'error': error, 'port': port, 'udp_port': udp, 'new': new, 'forwarding': wg_forward.enabled(), 'public_host': address, 'public': public,
            'host_only': os.environ.get('ADMIN_HOST_ONLY_GATEWAYS', ''), 'import': IMPORT.is_file(), 'import_key': (IMPORT.parent / 'registration.key').is_file(), 'web_public': WEB.get('public', False), 'web_allow': WEB.get('allow', []), 'web_hosts': WEB.get('hosts', [])}


def moved_keys():
    """{public key: new VPS} of interfaces made elsewhere, for example with WGDashboard, whose Controller moved away."""
    return (settings.read('settings.json') or {}).get('moved_keys', {})


def make_interface(form):
    """A new interface for a VPS that has none, or that should keep its own separate one."""
    with LOCK:
        if config():
            raise Invalid('VPS này đã được cài. Hãy tải lại trang.')
        try:
            address = ipaddress.IPv4Interface(str(form.get('address') or '').strip())
        except ValueError:
            raise Invalid('IP của VPS phải có dạng 10.66.0.1/24.') from None
        network = address.network
        if network.prefixlen > 30:
            raise Invalid('Ghi cả độ dài dải IP, ví dụ %s/24.' % address.ip)
        if address.ip in (network.network_address, network.broadcast_address):
            raise Invalid('IP %s là địa chỉ mạng, không dùng cho máy được. Ví dụ dùng %s/%d.' % (address.ip, network[1], network.prefixlen))
        if not 16 <= network.prefixlen <= 30 or not (network.is_private or network.subnet_of(ipaddress.ip_network('100.64.0.0/10'))):
            raise Invalid('Hãy chọn dải IP nội bộ từ /16 đến /30, ví dụ 10.66.0.1/24.')
        port = settings.port(form.get('udp_port'), 'Port WireGuard')
        if not host.udp_free(port):
            raise Invalid('Port UDP %d đang có chương trình khác dùng.' % port)
        name = wg_tunnel.create(STATE, str(address), listen_port=port, name=str(form.get('name') or '').strip(), forward=form.get('forward') is True)
        print('Đã tạo interface %s · %s' % (name, address), flush=True)
        return {'interface': name}


def drop_interface(form):
    with LOCK:
        if config():
            raise Invalid('VPS này đã được cài. Hãy tải lại trang.')
        wg_tunnel.delete(STATE, str(form.get('interface') or ''))
        return {'ok': True}


def candidate(form):
    """Settings from the form, or Invalid."""
    name = str(form.get('interface') or '')
    row = next((r for r in host.interfaces() if r['interface'] == name), None)
    if row is None:
        raise Invalid('Interface không còn trên VPS. Hãy quét lại.')
    if row['public_key'] in moved_keys() and form.get('import') is not True:  # Unless it comes back from a backup.
        raise Invalid('%s đã chuyển sang VPS %s với cùng khóa nên không quản lý ở đây được. Hãy chọn interface khác hoặc tạo mới.' % (name, moved_keys()[row['public_key']]))
    try:
        network = ipaddress.IPv4Network(str(form.get('network') or '').strip())
    except ValueError:
        raise Invalid('Dải IP client phải có dạng 10.8.0.0/24.') from None
    if not 16 <= network.prefixlen <= 30:
        raise Invalid('Dải IP client phải từ /16 đến /30.')
    address = next((n['ip'] for n in row['networks'] if ipaddress.ip_address(n['ip']) in network), '')
    if not address:
        raise Invalid('Dải %s không chứa địa chỉ của %s.' % (network, name))
    data = {'interface': name, 'network': str(network), 'address': address}
    data.update(connection(form))
    key = str(form.get('key') or '').strip()
    if not key and form.get('import') is True:
        key = old_key()
    data['key'] = new_key(key) if key else secrets.token_urlsafe(33)
    return data


def old_key():
    """The registration key of the old Controller, when it was copied beside the database."""
    try:
        return (IMPORT.parent / 'registration.key').read_text(encoding='utf-8').partition('\n')[0].strip()
    except FileNotFoundError:
        return ''
    except (OSError, UnicodeError):
        raise Invalid('Không đọc được state/import/registration.key.') from None


def connection(form):
    return {'port': settings.port(form.get('port'), 'Port đồng bộ'), 'public_host': settings.host(form.get('public_host')),
            'agents': settings.sources(form.get('agents')), 'web': settings.web(form),
            'host_only': settings.addresses(form.get('host_only'))}


def apply_host_only(data):
    os.environ['ADMIN_HOST_ONLY_GATEWAYS'] = ','.join(data['host_only'])


def new_key(key):
    if not 32 <= len(key) <= 256 or not key.isascii() or not key.isprintable() or ' ' in key:
        raise Invalid('Khóa đăng ký phải có ít nhất 32 ký tự, không dấu, không khoảng trắng.')
    return key


def check(form):
    """Try everything before anything is saved. Returns (settings or None, steps)."""
    data, steps = candidate(form), []

    def step(name, ok, text):
        steps.append({'name': name, 'ok': ok, 'text': text})
        return ok

    try:
        peers, others = host.peer_ips(data['interface'], ipaddress.ip_network(data['network']))
        text = '%d peer trong %s' % (len(peers), data['network'])
        if others:
            text += '; %d peer không có đúng một IP /32 trong dải này nên sẽ không được quản lý' % others
        step('Đọc ' + data['interface'], True, text)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, steps + [{'name': 'Đọc ' + data['interface'], 'ok': False, 'text': 'WireGuard không trả về danh sách peer.'}]
    if form.get('import') is True:
        reason = gateway_db.problem(IMPORT) if IMPORT.is_file() else 'không thấy tệp'
        if reason:
            step('Database cũ', False, 'Không dùng được gateway.db: %s.' % reason)
        else:
            with closing(sqlite3.connect(IMPORT.resolve().as_uri() + '?mode=ro', uri=True)) as con:
                ips = [r[0] for r in con.execute('SELECT wg_ip FROM gateways')]
            inside = sum(in_network(ip, data['network']) for ip in ips)
            step('Database cũ', bool(inside) or not ips, '%d máy trong dải %s%s. Tệp gốc được giữ nguyên.' % (
                inside, data['network'], '; %d bản ghi ngoài dải không được dùng' % (len(ips) - inside) if inside < len(ips) else ''))
    if not host.port_free(data['port']):
        step('Port đồng bộ', False, 'Port %d đang có chương trình khác dùng.' % data['port'])
    elif step('Port đồng bộ', True, 'TCP %d còn trống' % data['port']):
        folder = Path(tempfile.mkdtemp())
        (folder / 'data').mkdir()
        log = folder / 'log'
        with log.open('wb') as output:
            process = subprocess.Popen([sys.executable, '-B', str(HERE / 'controller_server.py')], stdout=output, stderr=output,
                                       env=environment(data, WG_SYNC_BIND='127.0.0.1') | {
                                           'WG_STATE_DIR': str(folder), 'WG_SYNC_STATS': '0', 'WG_ENROLL_DB': ''})
            try:
                answered = wait_for(speaks, data['port'], data['key'], data['network'])
            finally:
                process.terminate()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(5)
        shutil.rmtree(folder, ignore_errors=True)
        step('Controller trả lời', answered, 'Đăng ký có chữ ký hoạt động' if answered else 'Controller không khởi động được. Xem log container.')
    kind = host.firewall()
    steps.append({'name': 'Tường lửa', 'ok': True, 'info': True, 'text': host.NOTES[kind]})
    return (data if all(s['ok'] for s in steps) else None), steps


def in_network(ip, network):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(network)
    except ValueError:
        return False


def copy_database():
    """A consistent copy of the old database; the original is opened read-only."""
    temporary = DATA / '.import.db'
    temporary.unlink(missing_ok=True)
    try:
        with closing(sqlite3.connect(IMPORT.resolve().as_uri() + '?mode=ro', uri=True)) as old, closing(sqlite3.connect(str(temporary))) as new:
            old.backup(new)
        reason = gateway_db.problem(temporary)
        if reason:
            raise Invalid('Bản sao database không dùng được: ' + reason)
        os.chmod(temporary, 0o600)
        suite.put_in_place(temporary, DB)
    finally:
        temporary.unlink(missing_ok=True)
    for name in ('gateway_cli_keys.json', 'controller-agent-acks.json'):
        if (IMPORT.parent / name).is_file():
            shutil.copyfile(IMPORT.parent / name, DATA / name)
            os.chmod(DATA / name, 0o600)


def install(form):
    with LOCK:
        if config():
            raise Invalid('VPS này đã được cài. Hãy tải lại trang.')
        data, steps = check(form)
        if data is None:
            return {'ok': False, 'steps': steps}
        if data['web']['public'] and form.get('web_confirm') is not True:
            raise Invalid('Hãy xác nhận việc mở web ra Internet.')
        DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
        if DB.exists():  # Left by an earlier installation in this folder.
            suite.put_in_place(DB, DATA / ('gateway.db.before-install-%d' % time.time()))
        if form.get('import') is True:
            copy_database()
        gateway_db.init_db()
        kept = old_state.finish(STATE) if form.get('import') is True else {}
        settings.write('settings.json', dict({} if form.get('import') is True else {'own_keys': 'moving'}, **dict(settings.read('settings.json'), **data, **kept)))
        start_children(data)
        if not wait_for(answers, data['port']):
            raise Invalid('Đã lưu nhưng Controller chưa trả lời. Xem log container.')
        return {'ok': True, 'steps': steps, 'restart': apply_web(data)}


def install_by_hand(form):
    if mover.role('new').get('stage') == 'asking':
        raise Invalid('Đang chờ VPS cũ đồng ý. Hủy yêu cầu đó trước khi cài mới.')
    return install(form)


def apply_web(data):
    """Use the new web settings now. True when the listener itself has to be opened again."""
    web = data['web']
    if web['public'] != WEB['public'] or (web['public'] and data['public_host'] != WEB['address']):
        apply_host_only(data)
        return True
    apply_host_only(data)
    WEB.update(web)
    return False


def change(form):
    """Edit an installation. The interface and network stay, because the database belongs to them."""
    with LOCK:
        data = config()
        new = dict(data, **connection(form))
        key = str(form.get('key') or '').strip()
        if key:
            new['key'] = new_key(key)
        if new['web']['public'] and not data['web']['public'] and form.get('web_confirm') is not True:
            raise Invalid('Hãy xác nhận việc mở web ra Internet.')
        if new['port'] != data['port'] and not host.port_free(new['port']):
            raise Invalid('Port %d đang có chương trình khác dùng.' % new['port'])
        settings.write('settings.json', new)
        web_action('Đã lưu cài đặt Controller: ' + told_settings(data, new))
        if (new['port'], new['key']) != (data['port'], data['key']):
            start_children(new)
            if not wait_for(answers, new['port']):
                settings.write('settings.json', data)
                start_children(data)
                raise Invalid('Controller không chạy được với cài đặt mới. Đã quay lại cài đặt cũ.')
        return {'ok': True, 'restart': apply_web(new)}


# --- Result page and approvals -------------------------------------------

def interface_row(data):
    try:
        return host.interface(data['interface'])
    except (OSError, subprocess.SubprocessError):
        return None


def live_peers(data):
    try:
        return host.peer_ips(data['interface'], ipaddress.ip_network(data['network']))[0]
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def overview():
    data = config()
    row = interface_row(data) or {'udp_port': 0, 'public_key': '', 'peers': None}
    try:
        sync = json.loads(suite.read_text(RUNTIME / 'wg-sync-status.json'))
        if time.time() - sync['updated_at'] > 45:
            sync = {'ok': False, 'message': 'Tiến trình đồng bộ không cập nhật. Xem log container.'}
    except (OSError, ValueError, KeyError):
        sync = {'ok': False, 'message': 'Đang chờ lần đọc đầu tiên.'}
    web, own = data['web'], wg_tunnel.saved(STATE)
    return {
        'controller': {'host': data['public_host'], 'port': data['port'], 'running': bool(CHILDREN.get('controller')) and CHILDREN['controller'].alive()},
        'wireguard': {'interface': data['interface'], 'network': data['network'], 'address': data['address'],
                      'public_key': row['public_key'], 'udp_port': row['udp_port'], 'peers': row['peers'],
                      'own': data['interface'] in own, 'rules': wg_tunnel.rules_complete(STATE, data['interface']), 'forwarding': wg_forward.enabled()},
        'sync': {k: sync.get(k) for k in ('ok', 'message', 'live', 'skipped')},
        'blocked': firewall_state(), 'agents': data['agents'], 'host_only': os.environ.get('ADMIN_HOST_ONLY_GATEWAYS', ''), 'web': dict(web, port=WEB['port'], fingerprint=WEB.get('fingerprint', '')),
        'firewall': host.firewall_help(host.firewall_kind(), data['port'], row['udp_port'], ','.join(data['agents'][:1]) if len(data['agents']) == 1 else '',
                                       WEB['port'] if web['public'] else 0, web['allow'])
        if len(data['agents']) <= 1 else several_agents(data, row, web)}


def guide():
    """Real addresses and ports for the instructions, and the state of each part for the quick check."""
    data, view = config(), overview()
    try:
        machines = peer_issue.gateways(data)
    except (OSError, subprocess.SubprocessError):
        machines = []
    return {'role': 'controller', 'signed': True, 'version': version.VERSION, 'dns': data.get('peer_dns', PEER_DNS), **view,
            'machines': [{k: g[k] for k in ('wg_ip', 'label', 'machine', 'version', 'endpoint')} for g in machines]}


def firewall_state():
    """Whether devices and agents can come in through the firewall of this VPS: {'closed': ['TCP 9555'], 'commands'}, or closed None if unknown."""
    data = config()
    row = interface_row(data) or {'udp_port': 0}
    wanted = [(data['port'], 'tcp'), (row['udp_port'], 'udp')] + ([(WEB['port'], 'tcp')] if data['web']['public'] else [])
    kind = host.firewall_kind()
    closed = host.remembered('closed ports', 30, lambda: host.closed_ports(kind, wanted))
    commands = host.firewall_help(kind, data['port'], row['udp_port'], '', WEB['port'] if data['web']['public'] else 0)['commands']
    return {'closed': None if closed is None else ['%s %d' % (protocol.upper(), port) for port, protocol in closed],
            'commands': [c for c in commands if closed and any(str(port) in c.split() or 'port=%d' % port in c or '%d/%s' % (port, protocol) in c for port, protocol in closed)]}


def watch_firewall():
    """After the installation and whenever it changes: one line in the log, with the commands."""
    said = None
    while not STOPPING.wait(10):
        try:
            if not config() or mover.finished():
                continue
            settle_addresses()
            state = firewall_state()
        except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError):
            continue
        if state['closed'] == said:
            continue
        if state['closed']:
            web_action('CẢNH BÁO: tường lửa của VPS đang chặn %s, nên máy ở ngoài chưa vào được. Chạy trên VPS: %s' % (', '.join(state['closed']), ' ; '.join(state['commands'])))
        elif state['closed'] == []:
            print(version.now(), 'Tường lửa trên VPS: các port cần dùng đều mở. Tường lửa của nhà cung cấp VPS thì máy này không đọc được.', flush=True)
        else:
            print(version.now(), 'Không đọc được tường lửa của VPS. Xem lệnh mở port ở Cài đặt → Mở port.', flush=True)
        said = state['closed']


def take_care():
    keeper = care.Care(web_action, audit)
    while not STOPPING.wait(15):
        if not config() or mover.frozen() or mover.finished():
            continue
        try:
            status = json.loads(suite.read_text(RUNTIME / 'wg-sync-status.json'))
        except (OSError, ValueError):
            status = {}
        keeper.round(config(), status if isinstance(status, dict) else {})


def several_agents(data, row, web):
    kind = host.firewall_kind()
    result = host.firewall_help(kind, data['port'], row['udp_port'], data['agents'][0], WEB['port'] if web['public'] else 0, web['allow'])
    for source in data['agents'][1:]:
        extra = [c for c in host.firewall_help(kind, data['port'], 0, source)['commands'] if 'reload' not in c]
        result['commands'][:0] = extra
    result['ports'][0]['sources'] = data['agents']
    return result


def requests():
    data = config()
    live = live_peers(data)
    result, waiting = [], agent_enroll.pending()
    row = waiting and interface_row(data) or {'udp_port': 0, 'public_key': ''}  # Usually nobody waits.
    with closing(gateway_db.db_readonly()) as con:
        granted = dict(con.execute('SELECT gateway_ip,count(*) FROM gateway_peers WHERE enabled=1 GROUP BY gateway_ip'))
    try:
        free = peer_issue.next_address(data) if any(not i['wg_ip'] for i in waiting) else ''
    except (OSError, ValueError, subprocess.SubprocessError):
        free = ''
    for item in waiting:
        if not item['wg_ip']:  # A machine without an interface: it gets its address now.
            result.append(dict(item, state='want', other=[], free=free, network=data['network'], interface=data['interface']))
            continue
        state, other = identities.known(item['wg_ip'], item['public_key'])
        peer = None if live is None else live.get(item['wg_ip']) == item['public_key']
        result.append(dict(item, state=state, other=other, peer=peer, granted=granted.get(item['wg_ip'], 0),
                           interface=data['interface'], commands={
            'vps': 'sudo wg set %s peer %s allowed-ips %s/32' % (data['interface'], item['public_key'], item['wg_ip']),
            'vps_file': '[Peer]\nPublicKey = %s\nAllowedIPs = %s/32' % (item['public_key'], item['wg_ip']),
            'nas': '[Peer]\nPublicKey = %s\nEndpoint = %s:%d\nAllowedIPs = %s/32\nPersistentKeepalive = 25'
                   % (row['public_key'], data['public_host'], row['udp_port'], data['address'])}))
    return {'move': mover.asked(), 'leaving': mover.frozen() and not mover.finished(), 'requests': result, 'backups': agent_backup.view(data) if any(r.get('can_restore') for r in result) else [], 'help': agent_password.waiting(config()) if config() else [], 'changed': identities.changed(live) if live else []}


def approve(form):
    identifier, accept = str(form.get('id') or ''), form.get('approve') is True
    waiting = next((r for r in agent_enroll.pending() if r['id'] == identifier), None)
    if waiting is None:
        raise Invalid('Yêu cầu đã hết hạn hoặc đã được xử lý.')
    data, given, copy, asked = config(), '', form.get('restore') if accept else None, waiting['public_key']
    if copy and (waiting['wg_ip'] or not waiting['can_restore'] or not str(copy).isdigit()):
        raise Invalid('Máy này không nhận được bản sao lưu. Hãy cài bản mới trên máy đó rồi gửi lại yêu cầu.')
    try:
        if copy:
            given, tunnel, key = agent_backup.for_new_machine(data, int(copy))
            agent_enroll.assign(identifier, given, tunnel, key)
            waiting = dict(waiting, wg_ip=given, public_key=key)
        elif accept and not waiting['wg_ip']:
            given, tunnel = (peer_issue.for_client(data, waiting['public_key'], form) if waiting['client'] else
                             peer_issue.for_agent(data, waiting['public_key'], str(form.get('wg_ip') or '').strip()))
            agent_enroll.assign(identifier, given, tunnel)
            waiting = dict(waiting, wg_ip=given)
        agent_enroll.decide(identifier, accept, str(DB), form.get('grant_all') is not False,
                            data['interface'] if data else '', data['network'] if data else '')
    except (ValueError, OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
        if given:
            agent_enroll.unassign(identifier, asked)
            if not copy:  # That gateway was here before.
                peer_removal.delete(data['interface'], given, asked)
        raise Invalid(str(exc)) from None if isinstance(exc, ValueError) else exc
    with closing(gateway_db.db()) as con, con:
        admin_api.Store.audit(con, 'agent_approved' if accept else 'agent_rejected', waiting['wg_ip'], {},
                              {'public_key': waiting['public_key'], 'source': waiting['source']})
    if accept and waiting['client']:
        remember_dns(form)
    if copy:
        audit('web_action', given, {'text': 'Máy mới nhận bản sao lưu và thay cho gateway %s' % given})
    elif accept and not waiting['client'] and str(form.get('label') or '').strip():
        name_machine({'wg_ip': waiting['wg_ip'], 'public_key': waiting['public_key'], 'label': form['label']})
    return {'ok': True, 'wg_ip': waiting['wg_ip']}


def audit(operation, ip, detail):
    with closing(gateway_db.db()) as con, con:
        admin_api.Store.audit(con, operation, ip, {}, detail)


def dns_of(data, gateway, default):
    """The DNS server suggested for devices behind this gateway: the one used last there. A server in the network of one
    gateway cannot be reached through another. `peer_dns` is from before version 101, when only one was kept."""
    return data.get('gateway_dns', {}).get(gateway) or (data.get('peer_dns') if gateway == default else '') or PEER_DNS


def remember_dns(form):
    gateway, dns = str(form.get('gateway') or ''), str(form.get('dns') or '').strip()
    if gateway and dns:
        with LOCK:
            data = config()
            if data.get('gateway_dns', {}).get(gateway) != dns:
                settings.write('settings.json', dict(data, gateway_dns=dict(data.get('gateway_dns', {}), **{gateway: dns})))


def create_peer(form):
    answer = peer_issue.create(config(), form)
    remember_dns(form)
    audit('peer_issued', answer['wg_ip'], {'label': answer['label'], 'gateway': answer['gateway']})
    return answer


def delete_peer(form):
    ip, key = str(form.get('wg_ip') or ''), str(form.get('public_key') or '')
    data = config()
    if ip == data['address'] or not host.valid_key(key):
        raise Invalid('Peer không hợp lệ.')
    role = peer_removal.delete(data['interface'], ip, key)
    audit('peer_deleted', ip, {'public_key': key, 'role': role})
    return {'ok': True, 'own': data['interface'] in wg_tunnel.saved(STATE)}


def open_config(form):
    ip, key = str(form.get('wg_ip') or ''), str(form.get('public_key') or '')
    only = form.get('only')
    answer = peer_issue.show(config(), ip, key, {str(o) for o in only} if isinstance(only, list) else None, str(form.get('home') or ''))
    audit('peer_config_opened', ip, {})
    return answer


def tell_saved(answer):
    """One line for the log: what was saved for a device, and who still has to take it over."""
    s, name = answer['settings'], '%s (%s)' % (answer['label'], answer['wg_ip']) if answer['label'] else answer['wg_ip']
    text = 'Đã lưu config của %s: đi qua VPS %s; %s; DNS %s. %s' % (
        name, s['allowed'], 'đi qua gateway %s: %s' % (s['gateway'], s['through'] or 'chỉ máy đó') if s['gateway'] else 'không qua gateway nào', s['dns'] or 'không đặt',
        'Máy đó tự nhận sau vài giây.' if answer['managed'] else 'Thiết bị CHỈ đổi khi quét lại QR hoặc tải lại config.')
    return text


def change_peer(form):
    ip, key = str(form.get('wg_ip') or ''), str(form.get('public_key') or '')
    answer = peer_issue.change(config(), ip, key, form)
    audit('peer_changed', answer['wg_ip'], {'before': ip, 'gateway': answer['gateway'], 'text': tell_saved(answer)})
    return answer


def extras():
    """What the settings page shows of the parts that came with version 113."""
    data = config()
    with peer_issue.one_look():
        return {'log_days': care.log_days(data), 'backup': daily_backup.view(data), 'two_factor': bool(settings.read('settings.json')['auth'].get('totp')),
                'wake': wake.view(data), 'agent_otp': agent_password.pages(data), 'agent_backups': agent_backup.view(data)}


def set_log_days(form):
    if form.get('days') not in care.DAYS:
        raise Invalid('Hãy chọn 7 ngày, 30 ngày hoặc 6 tháng.')
    with LOCK:
        settings.write('settings.json', dict(config(), log_days=form['days']))
    count = care.forget(form['days'])
    web_action('Nhật ký nay giữ %d ngày, đã xóa %d dòng cũ hơn' % (form['days'], count))
    return {'days': form['days'], 'deleted': count}


def set_daily_backup(form):
    if form.get('keep') not in daily_backup.COUNTS:
        raise Invalid('Hãy chọn giữ 3, 7, 14 hoặc 30 bản.')
    with LOCK:
        data = dict(config(), daily_backup={'on': form['on'], 'keep': form['keep']})
        settings.write('settings.json', data)
        daily_backup.trim(data)
    web_action('Tự sao lưu hằng ngày: %s, giữ %d bản' % ('bật' if form['on'] else 'tắt', form['keep']))
    return daily_backup.view(data)


def backup_now(form):
    with LOCK:
        path = daily_backup.make(config())
    web_action('Đã sao lưu: ' + path.name)
    return daily_backup.view(config())


PENDING = {}  # The secret that is shown now, until a code proves that the phone has it.


def two_factor(form, source, named, cookie=''):
    """start: show a new secret; on: use it; off: password and code."""
    action = form.get('action')
    with LOCK:
        data = settings.read('settings.json')
        auth = data['auth']
        if action == 'start':
            settings.sign_in(auth, auth['username'], str(form.get('password') or ''), source, named, ask_code=False)
            if auth.get('totp'):
                raise Invalid('Đăng nhập hai lớp đang bật rồi.')
            PENDING.update(secret=totp.new_secret(), until=time.monotonic() + 900)
            side, path = qr.path(totp.address(PENDING['secret'], auth['username'], data.get('public_host', '')))
            return {'secret': PENDING['secret'], 'qr': {'side': side, 'path': path}}
        if action == 'on':
            if not PENDING or PENDING['until'] < time.monotonic():
                raise Invalid('Mã QR đã hết hạn. Hãy bấm Bật lại từ đầu.')
            settings.confirm(PENDING['secret'], form.get('code'))
            settings.write('settings.json', dict(data, auth=dict(auth, totp=PENDING['secret'])))
            PENDING.clear()
            settings.revoke_sessions(cookie)
        elif action == 'off':
            settings.sign_in(auth, auth['username'], str(form.get('password') or ''), source, named, form.get('code'))
            settings.write('settings.json', dict(data, auth={k: v for k, v in auth.items() if k != 'totp'}))
            settings.revoke_sessions(cookie)
        else:
            raise Invalid('Yêu cầu không hợp lệ.')
    web_action('Đã %s đăng nhập hai lớp' % ('bật' if action == 'on' else 'tắt'))
    return {'two_factor': action == 'on'}


def set_agent_otp(form):
    with LOCK:
        changed, line = agent_password.choose(config(), form.get('action'), form.get('wg_ip'), form.get('public_key'))
        settings.write('settings.json', changed)
    web_action(line)
    return agent_password.pages(config())


def set_update_channel(form):
    """Opt a Windows agent into prerelease updates without changing stable agents."""
    ip = str(form.get('wg_ip') or '').strip()
    if ip not in [g['wg_ip'] for g in peer_issue.gateways(config())]:
        raise Invalid('Không tìm thấy agent này.')
    channel = str(form.get('channel') or 'stable')
    if channel not in ('stable', 'beta'):
        raise Invalid('Kênh cập nhật không hợp lệ.')
    data = settings.read('settings.json') or {}
    agents = set(data.get('beta_agents', []))
    (agents.add(ip) if channel == 'beta' else agents.discard(ip))
    settings.write('settings.json', dict(data, beta_agents=sorted(agents)))
    web_action('Đã đặt kênh cập nhật %s cho agent %s' % (channel, ip))
    return {'wg_ip': ip, 'update_channel': channel}


def restore_agent(form):
    gateway = agent_backup.send_back(config(), form.get('id'))
    audit('web_action', gateway['wg_ip'], {'text': 'Đã gửi bản sao lưu cài đặt về agent %s' % (gateway['label'] or gateway['wg_ip'])})
    return {'agents': agent_backup.view(config())}


def reset_agent(form):
    """A new password for the page of an agent, what became of it, or no to somebody who asked for one."""
    ip, key = str(form.get('wg_ip') or ''), str(form.get('public_key') or '')
    if form.get('action') == 'state':
        return {'state': agent_password.state(key, str(form.get('order') or ''))}
    if form.get('action') == 'refuse':
        agent_password.refuse(key)
        audit('web_action', ip, {'text': 'Đã từ chối yêu cầu đặt lại mật khẩu agent của %s' % ip})
        return {'ok': True}
    if form.get('action') != 'reset':
        raise Invalid('Yêu cầu không hợp lệ.')
    result, name = agent_password.reset(config(), ip, key)
    audit('web_action', ip, {'text': 'Đã gửi yêu cầu đặt lại mật khẩu trang agent của %s' % name})
    return result


def wake_machine(form):
    web_action(wake.change(config(), form))
    return wake.view(config())


def limit_device(form):
    ip, key = str(form.get('wg_ip') or ''), str(form.get('public_key') or '')
    until, opened = device_limit.choose(config(), ip, key, str(form.get('last') or ''))
    text = 'Thiết bị %s: %s%s' % (ip, 'dùng được tới hết ngày ' + time.strftime('%d/%m/%Y', time.gmtime(until - 1 + 7 * 3600)) if until else 'không giới hạn ngày dùng', ', đã mở khóa' if opened else '')
    audit('web_action', ip, {'text': text})
    return {'until': until}


def look_closer(form):
    """Every part of the way of one machine, for the button Chẩn đoán."""
    data, ip, key = config(), str(form.get('wg_ip') or ''), str(form.get('public_key') or '')
    try:
        status = json.loads(suite.read_text(RUNTIME / 'wg-sync-status.json'))
    except (OSError, ValueError):
        status = {}
    try:
        with closing(gateway_db.db_readonly()) as con:
            rows = con.execute("SELECT after_json FROM admin_api_audit WHERE ts>? AND operation='agent_apply' AND target LIKE ? AND after_json LIKE '%\"L\\u1ed6I%' ORDER BY id DESC LIMIT 20", (int(time.time()) - 3600, '%/' + ip)).fetchall()
        said = list(dict.fromkeys(json.loads(r[0])['text'] for r in rows))
    except sqlite3.Error:
        said = []
    try:
        return diagnose.look(data, ip, key, STORE.health(), status, firewall_state()['closed'], said)
    except (OSError, subprocess.SubprocessError):
        return {'steps': [{'name': 'WireGuard trên VPS', 'ok': False, 'text': 'Không đọc được %s. Interface có đang bật không?' % data['interface']}], 'ok': False, 'verdict': 'Interface trên VPS không chạy.'}


def pause_peer(form):
    ip, key, stop = str(form.get('wg_ip') or ''), str(form.get('public_key') or ''), form.get('pause') is True
    peer_issue.pause(config(), ip, key, stop)
    if not stop:
        device_limit.forgive(key)
    audit('peer_paused' if stop else 'peer_resumed', ip, {})
    return {'ok': True}


def share_peer(form, header=''):
    ip, key = str(form.get('wg_ip') or ''), str(form.get('public_key') or '')
    if form.get('revoke') is True:
        peer_share.revoke(key)
        audit('peer_share_revoked', ip, {})
        return {'ok': True}
    token, expires = peer_share.create(ip, key, form.get('hours'), form.get('once') is True)
    audit('peer_shared', ip, {'expires': expires, 'once': form.get('once') is True})
    return {'base': outside_address(header), 'path': '/controller/share#' + token, 'expires': expires}


def outside_address(header):
    """Where somebody else can open this site, or '' when it only listens inside the VPS."""
    name, web = host_name(header), web_settings()
    try:
        inside = ipaddress.ip_address(name).is_loopback
    except ValueError:
        inside = name == 'localhost'
    if not inside:
        return 'https://' + header.strip().lower()
    domains = sorted(set(web['hosts']) | STACK_HOSTS | TRUSTED)
    return 'https://' + domains[0] if domains else 'https://%s:%d' % (config()['public_host'], WEB['port']) if web['public'] else ''


def wireguard():
    """The interface and its live counters."""
    data, own = config(), wg_tunnel.saved(STATE)
    row = interface_row(data)
    try:
        peers = peer_issue.traffic(data['interface']) if row else {}
    except (OSError, subprocess.SubprocessError):
        row, peers = None, {}
    return {'running': row is not None, 'interface': data['interface'], 'address': data['address'], 'network': data['network'], 'now': int(time.time()),
            'udp_port': row['udp_port'] if row else 0, 'public_key': row['public_key'] if row else '', 'host': data['public_host'],
            'own': data['interface'] in own, 'relay': wg_tunnel.relayed(own[data['interface']]) if data['interface'] in own else None, 'blocked': firewall_state(), 'peers': peers}


def interface_port(form):
    data = config()
    with LOCK:
        port = wg_tunnel.checked(form.get('port'), 25)[0]
        wg_tunnel.change_port(STATE, data['interface'], port)
        host.forget()
    audit('interface_port', data['address'], {'port': port})
    return {'udp_port': port}


def interface_relay(form):
    data, on = config(), form.get('on') is True
    with LOCK:
        wg_tunnel.set_relay(STATE, data['interface'], on)
    audit('web_action', data['address'], {'text': ('Đã cho' if on else 'Đã ngừng cho') + ' các máy trong VPN kết nối với nhau qua VPS'})
    return {'relay': on}


def interface_restart(form):
    data = config()
    with LOCK:
        wg_tunnel.restart(STATE, data['interface'])
        host.forget()
        peer_issue.keep(data['interface'], ipaddress.ip_network(data['network']))
    audit('interface_restarted', data['address'], {})
    return {'ok': True}


def release_view(fresh=False):
    """This version and the newest one at GitHub and Docker Hub. Changing the image is up to the administrator."""
    found = latest.look(fresh)
    offer = found['docker'] if version.newer(found['docker']) else ''
    return dict(found, version=version.VERSION, offer=offer, image=latest.image(offer) if offer else '', page=latest.PAGE,
                waiting=found['github'] if version.newer(found['github'], found['docker'] or version.VERSION) and version.newer(found['github']) else '')


# --- Move to another VPS ---------------------------------------------------

OFFERED = {}  # The move part of the file that was just read and its settings, until the request is sent.


def machines():
    try:
        return [{k: g[k] for k in ('wg_ip', 'label', 'machine', 'version')} for g in peer_issue.gateways(config())]
    except (OSError, subprocess.SubprocessError, sqlite3.Error):
        return []


def move_view():
    known = machines() if config() and not mover.finished() else ()
    view = config() and mover.old_view(known) or mover.new_view(known)
    if view and view['stage'] == 'finished':
        name = config()['interface']
        view.update(interface=name, port=config()['port'], own=name in wg_tunnel.saved(STATE), up=name in wg_tunnel.interfaces(), journal=mover.journal())
    if view and view['role'] == 'new' and view['wanted'] and not (view['checked'] or {}).get('ok'):
        view['firewall'] = host.firewall_help(host.firewall_kind(), view['wanted']['port'], view['wanted']['udp'])
    return {'move': view}


def move_code(form):
    made = mover.make_code(config())
    mover.note('đã tạo mã chuyển')
    return made


def move_read(form):
    """New VPS: the code of the old one instead of a file. Everything else is asked from there."""
    offered, old, seen = mover.read_code(form.get('code'))
    return {'move': move_summary(offered, old, (True, seen))}


def move_summary(offered, old, answered=None):
    OFFERED.clear()
    OFFERED.update(offered, old=old)
    address, public = host.public_address()
    answers, seen = answered or mover.hello(offered)
    return {'answers': answers, 'from': str(offered.get('host'))[:253], 'interface': old['interface'], 'network': old.get('network', ''), 'port': old.get('port', 0), 'udp': offered.get('udp', 0), 'public_host': address if public else seen}


def move_ask(form):
    """New VPS: nothing is installed yet, only the request goes out."""
    if not OFFERED:
        raise Invalid('Hãy dán lại mã chuyển.')
    wanted = mover.place(form.get('public_host'), form.get('port'), form.get('udp'))
    if wanted['host'] == OFFERED.get('host') and wanted['port'] == OFFERED.get('port'):
        raise Invalid('Địa chỉ này là của VPS cũ. Hãy nhập địa chỉ của VPS mới.')
    wg_tunnel.check_kernel()
    mover.begin(OFFERED, wanted, OFFERED['old'])
    try:
        begin_moving()
    except Invalid:
        mover.close()
        raise
    mover.note('đã xin nhận chuyển từ VPS cũ %s về %s' % (OFFERED['host'], mover.where(wanted)))
    return move_view()


def begin_moving():
    drop_half()
    mover.Mover(install_moved, mover.mover_arrived, move_problems, lambda: [m['wg_ip'] for m in machines()]).start()


def move_problems(move):
    try:
        return old_state.obstacles(move['interface'], ipaddress.ip_network(move['network'])) if move.get('network') else []
    except (OSError, ValueError, subprocess.SubprocessError):
        return ['Không đọc được danh sách interface của VPS này.']


def drop_half():
    """An interface from the move file, left when the container stopped in the middle of the installation."""
    name = mover.role('new').get('interface')
    if config() or not name or not (STATE / 'import' / old_state.MARK).is_file() or name not in wg_tunnel.saved(STATE):
        return
    try:
        wg_tunnel.delete(STATE, name)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print('Chưa dọn được interface %s: %s' % (name, exc), flush=True)


def install_moved(content, move):
    """The data of the old VPS as it is now, with the address of this one."""
    with LOCK:
        if config():
            return  # Restarted just after the installation.
        wanted, end = move['wanted'], time.monotonic() + 10
        while time.monotonic() < end and not (wg_tunnel.udp_free(wanted['udp']) and host.port_free(wanted['port'])):
            time.sleep(0.5)
        found = old_state.take(content, STATE, move['key'], wanted['udp'])
        form = {'interface': found['interface'], 'network': found['network'], 'import': True, 'public_host': wanted['host'], 'port': wanted['port'], 'agents': '', 'host_only': found['host_only'],
                'web_public': WEB['public'], 'web_confirm': True, 'web_allow': ', '.join(WEB.get('allow', ())), 'web_hosts': ', '.join(found['web_hosts'])}
        try:
            result = install(form)
            if not result['ok']:
                raise Invalid(next((s['name'] + ': ' + s['text'] for s in result['steps'] if not s['ok']), 'Không cài được.'))
        except Exception as exc:
            if config():  # Installed; it is only slow. The old VPS sends nobody before it could call this one.
                mover.note('dữ liệu đã cài nhưng cần xem lại: %s' % exc)
                return
            if found['made']:  # Nothing may be left in the way of the next attempt.
                wg_tunnel.delete(STATE, found['interface'])
            raise


def move_again(form):
    mover.again()
    try:
        begin_moving()
    except Invalid as exc:
        mover.fail(str(exc))
        raise
    return move_view()


def move_approve(form):
    result = mover.approve(form)
    if result['ok']:
        mover.note('đã đồng ý chuyển sang ' + mover.where(mover.role('old')['wanted']) if form.get('approve') is True else 'đã từ chối yêu cầu của VPS mới')
    return result


def move_check(form):
    return mover.check()


def move_redo(form):
    mover.redo()
    mover.note('đã rút lại đồng ý, quay về bước kiểm tra')
    return {'ok': True}


def move_cancel(form):
    mover.cancel()
    mover.note('đã xóa trạng thái chuyển')
    return {'ok': True}


def move_finish(form):
    """The old VPS stops for good. Its data stays, so that it can come back."""
    mover.finish(machines())
    mover.note('đã kết thúc trên VPS này, %s quản lý từ bây giờ' % mover.role('old')['wanted']['host'])

    def end():
        time.sleep(6)  # The new VPS asks every few seconds and learns it.
        with LOCK:
            if not config() or not mover.finished():
                return  # Used again, or cleared, in the meantime.
            start_children(config(), 'controller')  # It only answers questions about the move from now on.
            wg_tunnel.stop_all(STATE)
            host.forget()
            mover.note('đã tắt interface, VPS này không còn quản lý máy nào, chỉ trả lời về lần chuyển')
    threading.Thread(target=end, daemon=True).start()
    return {'ok': True, 'own': config()['interface'] in wg_tunnel.saved(STATE), 'interface': config()['interface']}


def move_resume(form):
    mover.resume()
    wg_tunnel.restore(STATE)
    host.forget()
    start_children(config())
    mover.note('dùng lại VPS này làm Controller')
    return {'ok': True}


def clear_data():
    """What belongs to a Controller, but not its settings and interface."""
    for base in ('gateway.db', 'agent-enroll.db'):
        for part in ('', '-wal', '-shm', '-journal'):
            (DATA / (base + part)).unlink(missing_ok=True)
    daily_backup.clear()
    for path in (DATA / 'traffic.db', DATA / 'gateway_cli_keys.json', DATA / 'controller-agent-acks.json', DATA / 'controller-sync-status.json', RUNTIME / 'wg-sync-status.json', RUNTIME / 'wg-runtime-status.json'):
        path.unlink(missing_ok=True)


LEFT = ('version', 'auth', 'trusted', 'web', 'public_host', 'moved_keys')  # Belong to this VPS and its web page.


def move_leave(form):
    """Old VPS, after the end of the move: delete the interface and all data of the Controller that is now elsewhere,
    and go back to the page where another interface is chosen or made."""
    if not config() or not mover.finished() or form.get('confirm') != 'XOA':
        raise Invalid('Chỉ xóa được sau khi đã kết thúc chuyển VPS, và gõ XOA để xác nhận.')
    time.sleep(max(0, min(8, mover.role('old')['finished'] + 8 - time.time())))  # The new VPS first learns about the end.
    with LOCK:
        data, went = config(), mover.role('old').get('wanted', {}).get('host', '')
        if not data or not mover.finished():
            raise Invalid('Trạng thái chuyển vừa thay đổi. Hãy tải lại trang.')
        name, row = data['interface'], interface_row(data)
        try:
            wg_tunnel.stop_all(STATE)
            if name in wg_tunnel.saved(STATE):
                wg_tunnel.delete(STATE, name)
                row = None
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise Invalid('Chưa xóa gì, vì không tắt được interface %s: %s' % (name, exc)) from None
        stop_children()
        kept = {k: v for k, v in settings.read('settings.json').items() if k in LEFT}
        if row and row['public_key']:  # Made elsewhere: it is not ours to delete, but must not be managed twice.
            kept['moved_keys'] = dict(kept.get('moved_keys', {}), **{row['public_key']: went})
        settings.write('settings.json', kept)
        finish_leaving()
        os.environ['ADMIN_HOST_ONLY_GATEWAYS'] = ''
        host.forget()
    print('Đã rời quản lý %s và xóa dữ liệu của nó. VPS này có thể quản lý interface khác hoặc tạo mới.' % name, flush=True)
    return {'ok': True}


BACKUP_VALID = 1800


def stop_managing(form):
    """A Controller in use: give up its interface and go back to the page where another one is chosen or made. An
    interface made here is deleted with its key; one made elsewhere goes on running as it is."""
    data = config()
    if form.get('confirm') != 'XOA':
        raise Invalid('Gõ XOA để xác nhận.')
    if mover.role('new').get('stage') == 'running':
        raise Invalid('Đang nhận máy từ VPS cũ. Đợi xong, hoặc bấm Đóng thông báo ở mục Sao lưu và chuyển VPS, rồi thử lại.')
    if 'at' not in BACKED or time.monotonic() - BACKED['at'] > BACKUP_VALID:
        raise Invalid('Hãy tải bản sao lưu trước. Bản tải trong 30 phút gần đây mới được tính.')
    with LOCK:
        if config() != data or mover.frozen():
            raise Invalid('Cài đặt vừa thay đổi. Hãy tải lại trang.')
        name, own = data['interface'], data['interface'] in wg_tunnel.saved(STATE)
        stop_children()
        try:
            if own:
                wg_tunnel.delete(STATE, name)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            try:
                wg_tunnel.restore(STATE)
                peer_issue.keep(name, ipaddress.ip_network(data['network']))
            except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
                pass  # The programs started below try it again.
            start_children(data)
            raise Invalid('Chưa xóa gì, vì không tắt được interface %s: %s' % (name, exc)) from None
        if mover.Mover.current:
            mover.Mover.current.stop()
        settings.write('settings.json', {k: v for k, v in settings.read('settings.json').items() if k in LEFT})
        clear_data()
        mover.cancel()
        BACKED.clear()
        os.environ['ADMIN_HOST_ONLY_GATEWAYS'] = ''
        host.forget()
    print('Đã ngừng quản lý %s và xóa dữ liệu của nó. %s' % (name, 'Interface đã bị xóa.' if own else 'Interface vẫn chạy như cũ.'), flush=True)
    return {'ok': True}


def finish_leaving():
    """Also at the start, when the container stopped in the middle of it."""
    if settings.read('settings.json') is not None and not config() and (mover.role('old') or mover.role('new').get('stage') in ('running', 'done')):
        clear_data()
        mover.cancel()  # Last: it says that something is left to do.


def move_wipe(form):
    """New VPS: undo an installation that came from the old one, and go back to the page before it. The account stays."""
    if not config() or not mover.role('new') or form.get('confirm') != 'XOA':
        raise Invalid('Chỉ xóa được Controller nhận từ VPS cũ, sau khi gõ XOA để xác nhận.')
    if mover.Mover.current:
        mover.Mover.current.stop()
    with LOCK:
        name = config()['interface']
        stop_children()
        try:
            if name in wg_tunnel.saved(STATE):
                wg_tunnel.delete(STATE, name)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            start_children(config())
            raise Invalid('Chưa xóa gì, vì không tắt được interface %s: %s' % (name, exc)) from None
        settings.write('settings.json', {k: v for k, v in settings.read('settings.json').items() if k in ('version', 'auth', 'trusted')})
        clear_data()
        old_state.finish(STATE)
        mover.cancel()
        host.forget()
    print('Đã xóa dữ liệu nhận từ VPS cũ, có thể chuyển lại', flush=True)
    return {'ok': True, 'restart': True}


def move_close(form):
    if config():
        mover.close()
        return {'ok': True}
    if mover.Mover.current:
        mover.Mover.current.stop()
    with LOCK:  # Not in the middle of an installation.
        if not config():
            drop_half()
            old_state.finish(STATE)  # Copies of the keys.
        mover.close()
    return {'ok': True}


def name_machine(form):
    ip = str(form.get('wg_ip') or '')
    label = peer_issue.name(ip, str(form.get('public_key') or ''), form.get('label'))
    audit('label', ip, label)
    return {'label': label}


def set_gateway_port(form):
    with LOCK:
        data, port = gateway_port.choose(config(), str(form.get('wg_ip') or ''), form.get('port'))
        settings.write('settings.json', data)
    audit('gateway_port', str(form['wg_ip']), {'port': port})
    return {'port': port}


def set_gateway_host(form):
    data = config()
    gateway = next((g for g in peer_issue.gateways(data) if g['wg_ip'] == str(form.get('wg_ip') or '')), None)
    if gateway is None:
        raise Invalid('Gateway này không còn hoạt động. Hãy tải lại trang.')
    with LOCK:
        data, line = gateway_host.choose(config(), gateway, form.get('host'))
        settings.write('settings.json', data)
    web_action(line)
    return {'host': gateway_host.chosen(gateway['public_key'])}


def set_gateway_address(form):
    ip = str(form.get('wg_ip') or '')
    with LOCK:
        wanted = gateway_address.choose(config(), ip, form.get('new_ip'))
    audit('gateway_address', ip, {'wg_ip': wanted} if wanted != ip else {'text': 'Đã hủy yêu cầu đổi IP của gateway ' + ip})
    return {'wg_ip': wanted}


def change_address(form):
    """Another address for any machine in the table: a device at once, a gateway through its agent."""
    ip, key, data = str(form.get('wg_ip') or ''), str(form.get('public_key') or ''), config()
    gateway = next((g for g in peer_issue.gateways(data) if g['wg_ip'] == ip), None)
    if gateway:
        if gateway['public_key'] != key:
            raise Invalid('Máy này đã thay đổi. Hãy tải lại trang.')
        return dict(set_gateway_address(form), gateway=True)
    if mover.frozen():
        raise Invalid('Controller đang chuyển sang VPS khác. Hãy đổi IP trên VPS mới.')
    answer = peer_issue.move(data, ip, key, form.get('new_ip'))
    if answer['wg_ip'] != ip:
        audit('peer_address', answer['wg_ip'], {'text': 'Đã đổi IP của thiết bị từ %s sang %s' % (ip, answer['wg_ip'])})
    return dict(answer, gateway=False)


def settle_addresses():
    with LOCK:
        if config():
            gateway_address.settle(config, lambda data: settings.write('settings.json', data))


def gateway_settings():
    """The UDP port and the ordered address of each gateway."""
    settle_addresses()
    data = config()
    return dict(gateway_port.view(data), addresses=gateway_address.view(data), settings=agent_password.said(), hosts={g['wg_ip']: gateway_host.chosen(g['public_key']) for g in peer_issue.gateways(data)})


def set_default_gateway(form):
    address = str(form.get('wg_ip') or '')
    active = peer_issue.gateways(config())
    if address not in [g['wg_ip'] for g in active]:
        raise Invalid('Gateway này không còn hoạt động. Hãy tải lại trang.')
    with LOCK:
        data = config()
        before = peer_issue.default_gateway(data, active)
        if data.get('peer_dns'):  # It belongs to the gateway that was the default until now.
            data = dict({k: v for k, v in data.items() if k != 'peer_dns'}, gateway_dns={before: data['peer_dns'], **data.get('gateway_dns', {})})
        settings.write('settings.json', dict(data, default_gateway=address))
    audit('default_gateway', address, {})
    return {'default': address}


def clean_peers(form):
    """Delete all records of peers that no longer exist, but only those the user was shown."""
    interface, wanted = config()['interface'], form.get('wg_ips')
    if not isinstance(wanted, list):
        raise Invalid('Dữ liệu không hợp lệ')
    done = []
    for ip, key in peer_removal.gone(interface):
        if ip in wanted:
            peer_removal.delete(interface, ip, key)
            audit('peer_deleted', ip, {'public_key': key})
            done.append(ip)
    return {'deleted': done}


def issued():
    data, shares, limits = config(), peer_share.active(), device_limit.view()
    try:
        twins = json.loads(suite.read_text(RUNTIME / 'wg-sync-status.json')).get('shared') or {}
    except (OSError, ValueError):
        twins = {}
    live = live_peers(data) or {}
    try:
        free = peer_issue.next_address(data)
    except (OSError, ValueError, subprocess.SubprocessError):
        free = ''
    try:
        nas = peer_issue.gateways(data)
    except (OSError, subprocess.SubprocessError):
        nas = []
    try:
        gone = [ip for ip, _ in peer_removal.gone(data['interface'])]
    except (OSError, subprocess.SubprocessError):
        gone = []
    default = peer_issue.default_gateway(data, nas)
    nas = [dict(g, dns=dns_of(data, g['wg_ip'], default)) for g in nas]
    return {'gone': gone, 'rdp': agent_password.remote_desktop(), 'twins': sorted(twins.values(), key=ipaddress.ip_address), 'internet': wg_tunnel.rules_complete(STATE, data['interface']) is not None, 'gateways': nas, 'default': default, 'peers': [dict(r, live=live.get(r['wg_ip']) == r['public_key'], share=shares.get(r['public_key']), until=limits.get(r['public_key'], 0)) for r in peer_issue.listed()], 'free': free, 'network': data['network']}


def replace_key(form):
    data = config()
    ip, old, new = (str(form.get(k) or '') for k in ('wg_ip', 'old_key', 'public_key'))
    if not (host.valid_key(old) and host.valid_key(new)):
        raise Invalid('Key không hợp lệ.')
    live = live_peers(data)
    if live is None:
        raise Invalid('Không đọc được WireGuard nên chưa thể đổi key.')
    identities.replace(ip, old, new, live)
    print(version.now(), 'Đã đổi key của máy: ' + ip, flush=True)
    return {'ok': True}


def create_account(form, domain=''):
    global FAILURES
    with LOCK:
        if settings.read('settings.json') is not None:
            raise Invalid('Tài khoản đã được tạo. Hãy đăng nhập.')
        if not hmac.compare_digest(str(form.get('code', '')).strip().encode(), CODE.encode()):
            FAILURES += 1
            if FAILURES >= 10:
                new_code()
                raise Invalid('Sai mã quá nhiều lần. Mã mới đã được in ra log.')
            raise Invalid('Mã không đúng. Lấy mã mới nhất trong log của container.')
        auth = settings.new_login(str(form.get('username', '')).strip(), str(form.get('password') or ''))
        # Whoever knows the code from the log opened this domain on purpose, so it stays allowed.
        settings.write('settings.json', {'version': 1, 'auth': auth, 'trusted': [domain] if domain else [], 'session_epoch': 0})
        if domain:
            TRUSTED.add(domain)


def change_password(form, source, named):
    """Needs the present password, also from someone who is signed in. Every browser has to sign in again."""
    with LOCK:
        data = settings.read('settings.json')
        settings.sign_in(data['auth'], data['auth']['username'], str(form.get('old') or ''), source, named, ask_code=False)
        kept = {'totp': data['auth']['totp']} if data['auth'].get('totp') else {}
        settings.write('settings.json', dict(data, auth=dict(settings.new_login(data['auth']['username'], str(form.get('password') or '')), **kept)))
        settings.close_all_sessions()


# --- Web ------------------------------------------------------------------

def host_name(header):
    name = header.strip().lower().rstrip('.')
    return name[1:name.index(']')] if name.startswith('[') and ']' in name else name.rpartition(':')[0] if ':' in name else name


def trusted_proxy(address):
    try:
        peer = ipaddress.ip_address(address)
    except ValueError:
        return False
    configured = ','.join((os.environ.get('VPS_WEB_TRUSTED_PROXIES', ''),
                           os.environ.get('WEB_TRUSTED_PROXIES', ''),
                           '127.0.0.1/32,::1/128'))
    for item in re.split(r'[\s,;]+', configured):
        try:
            if item and peer in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False


def host_allowed(header):
    """IP addresses cannot be used for DNS rebinding; other names must be listed."""
    name = host_name(header)
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        configured = {host_name(item) for item in (*STACK_HOSTS, *TRUSTED, *WEB.get('hosts', ())) if item}
        return name == 'localhost' or name in configured


FROZEN = 'Controller đang chuyển sang VPS mới nên không sửa ở đây nữa. Hãy sửa trên VPS mới.'
MOVE_POSTS = {'/api/move-check', '/api/move-redo', '/api/move-approve', '/api/move-cancel', '/api/move-finish', '/api/move-resume', '/api/move-leave'}
GETS = {'/api/gateway-ports': gateway_settings, '/api/move': move_view, '/api/release': release_view, '/api/extras': extras, '/api/traffic': traffic.view, '/api/overview': overview, '/api/requests': requests, '/api/issued': issued, '/api/wireguard': wireguard}
POSTS = {'/api/check': lambda form: {'steps': check(form)[1]}, '/api/install': install_by_hand,
         '/api/move-read': move_read, '/api/move-ask': move_ask, '/api/move-again': move_again, '/api/move-close': move_close, '/api/make-interface': make_interface, '/api/drop-interface': drop_interface}
WEB_WORDS = {'/api/trace-create': 'lượt Trace', '/api/check': 'kiểm tra cài đặt', '/api/install': 'cài Controller', '/api/make-interface': 'tạo interface', '/api/drop-interface': 'bỏ interface vừa tạo', '/api/release-check': 'kiểm tra bản mới',
             '/api/settings': 'cài đặt Controller', '/api/approve': 'duyệt máy', '/api/replace-key': 'key mới của máy', '/api/create-peer': 'thiết bị mới', '/api/delete-peer': 'xóa thiết bị', '/api/peer-config': 'mở QR / config',
             '/api/change-peer': 'sửa thiết bị', '/api/pause-peer': 'tạm khóa thiết bị', '/api/default-gateway': 'gateway mặc định', '/api/name-machine': 'tên máy', '/api/gateway-host': 'tên DDNS của gateway', '/api/gateway-port': 'port UDP của gateway', '/api/gateway-address': 'IP của gateway', '/api/change-address': 'IP của máy', '/api/interface-port': 'port WireGuard', '/api/interface-restart': 'khởi động lại interface', '/api/interface-relay': 'việc nối các máy qua VPS',
             '/api/clean-peers': 'dọn thiết bị đã xóa', '/api/share-peer': 'link chia sẻ', '/api/backup': 'bản sao lưu', '/api/account': 'tài khoản', '/api/password': 'mật khẩu mới', '/api/stop-managing': 'việc ngừng quản lý interface',
             '/api/log-days': 'thời hạn nhật ký', '/api/daily-backup': 'tự sao lưu', '/api/backup-now': 'bản sao lưu', '/api/backup-file': 'bản sao lưu tải về', '/api/two-factor': 'đăng nhập hai lớp', '/api/agent-password': 'mật khẩu của agent', '/api/agent-otp': 'yêu cầu hai lớp cho agent', '/api/agent-restore': 'khôi phục agent', '/api/wake': 'bật máy từ xa', '/api/device-limit': 'hạn dùng của thiết bị'}


def told_settings(before, after):
    """What changed, without the key."""
    said = []
    for key, word in (('public_host', 'địa chỉ VPS'), ('port', 'port đồng bộ'), ('agents', 'IP agent được phép'), ('host_only', 'gateway chỉ nhận /32'), ('web', 'truy cập web'), ('peer_dns', 'DNS')):
        old, new = (json.dumps(d.get(key), ensure_ascii=False) for d in (before, after))
        if old != new:
            said.append('%s %s → %s' % (word, old, new))
    if before.get('key') != after.get('key'):
        said.append('khóa đăng ký (không ghi giá trị)')
    return '; '.join(said) or 'không có gì khác'


def web_action(text):
    if config():
        audit('web_action', '-', {'text': text})
    else:
        print(version.now(), text, flush=True)


def device_ping(form):
    from modules.agent_registration import _controller_wg_ip
    presence = STORE.health()['peer_presence'] if form.get('start') in ('yes', 'resume') else None
    return peer_checks_api.devices(form, presence, _controller_wg_ip())


def trace_create(form):
    result = peer_checks_api.create(form)
    web_action('THÀNH CÔNG: đã giao lượt Trace')
    return result


def route_create(form):
    result = route_web.create(form)
    web_action('THÀNH CÔNG: đã tạo vòng đo route')
    return result


INSTALLED_POSTS = {'/api/stop-managing': stop_managing, '/api/move-leave': move_leave, '/api/move-wipe': move_wipe, '/api/move-code': move_code, '/api/move-check': move_check, '/api/move-redo': move_redo, '/api/move-approve': move_approve, '/api/move-cancel': move_cancel, '/api/move-finish': move_finish, '/api/move-resume': move_resume, '/api/move-close': move_close, '/api/release-check': lambda form: release_view(True), '/api/settings': change, '/api/approve': approve, '/api/replace-key': replace_key,
                   '/api/trace-create': trace_create, '/api/trace-view': peer_checks_api.view,
                   '/api/device-ping': device_ping,
                   '/api/route-create': route_create, '/api/route-view': route_web.view,
                   '/api/create-peer': create_peer, '/api/delete-peer': delete_peer,
                   '/api/peer-config': open_config, '/api/change-peer': change_peer, '/api/pause-peer': pause_peer, '/api/default-gateway': set_default_gateway, '/api/name-machine': name_machine, '/api/gateway-port': set_gateway_port, '/api/gateway-address': set_gateway_address, '/api/gateway-host': set_gateway_host, '/api/change-address': change_address,
                   '/api/interface-port': interface_port, '/api/interface-restart': interface_restart, '/api/interface-relay': interface_relay, '/api/clean-peers': clean_peers,
                   '/api/log-days': set_log_days, '/api/daily-backup': set_daily_backup, '/api/backup-now': backup_now, '/api/wake': wake_machine, '/api/agent-password': reset_agent, '/api/agent-otp': set_agent_otp, '/api/update-channel': set_update_channel, '/api/agent-restore': restore_agent, '/api/device-limit': limit_device, '/api/diagnose': look_closer}


@functools.lru_cache(None)  # The files of an image do not change while it runs.
def script(path):
    """(content, compressed, name of this content) of one of SCRIPTS."""
    content = suite.shared('guide.js') if path == '/guide.js' else suite.script() if path == '/suite.js' else (HERE / path[1:]).read_bytes()
    content = content if isinstance(content, bytes) else content.encode()
    return content, gzip.compress(content, 9, mtime=0), hashlib.sha256(content).hexdigest()[:16]


SCRIPTS = ('/first.js', '/ui.js', '/rules.js', '/enroll.js', '/peerconfig.js', '/guide.js', '/suite.js', '/machine.js', '/extras.js', '/route_matrix.js', '/peer_checks.js')


def named_scripts(page):
    """The address of a script changes with its content, so a browser may keep it for good."""
    for path in SCRIPTS:
        public = path if path == '/guide.js' else '/controller' + path
        page = page.replace(b'src="%s"' % public.encode(), b'src="%s?v=%s"' % (public.encode(), script(path)[2].encode()))
    return page


NUMBERS = {'port', 'udp', 'udp_port', 'listen', 'hours', 'days', 'keep', 'id'}
FLAGS = {'approve', 'failover', 'forward', 'grant_all', 'import', 'on', 'once', 'open', 'pause', 'relay', 'revoke', 'via_vps', 'web_confirm', 'web_public'}
LISTS = {'gateways', 'only', 'wg_ips', 'backup_exits'}
MUST_SAY = {'/api/approve': 'approve', '/api/pause-peer': 'pause', '/api/interface-relay': 'on', '/api/daily-backup': 'on'}  # Left out, it would mean the opposite.


def typed(path, form):
    """The form with every field as it is meant, or Invalid: a list as a name or a word as yes would be taken for
    something else. An empty field (null) counts as left out."""
    form = {name: value for name, value in form.items() if value is not None}
    for name, value in form.items():
        if name in FLAGS:
            good = isinstance(value, bool)
        elif name in LISTS:
            good = isinstance(value, list) and all(isinstance(v, str) for v in value)
        else:
            good = isinstance(value, str) or name in NUMBERS and type(value) is int
        if not good:
            raise Invalid('Dữ liệu không hợp lệ ở mục “%s”.' % name[:30])
    if path in MUST_SAY and MUST_SAY[path] not in form:
        raise Invalid('Yêu cầu thiếu mục “%s” nên chưa làm gì.' % MUST_SAY[path])
    return form


# What each page asks for as soon as it opens. None of it is secret from somebody who is signed in.
FIRST = {'main': ('/admin/v1/peers', '/api/issued', '/api/requests', '/admin/v1/health', '/api/wireguard', '/admin/v1/sync-status', '/admin/v1/ui-config', '/admin/v1/overview',
                  '/admin/v1/agent-connections', '/admin/v1/gateway-admin', '/admin/v1/audit-page?limit=25'),
         'settings': ('/api/state', '/api/requests', '/api/suite', '/api/overview', '/api/issued', '/api/wireguard', '/api/move', '/admin/v1/health', '/admin/v1/peers', '/api/gateway-ports')}
FIRST_WAIT = 0.5  # Seconds. What is slower than this is left out, and the page asks for it itself.


class Handler(admin_api.Handler):
    """Connections stay open between questions: over the Internet a new one with HTTPS costs more than most answers."""
    protocol_version = 'HTTP/1.1'
    disable_nagle_algorithm = True
    wbufsize = 65536  # The head and the body of an answer leave together.
    basic_auth = False
    timeout = 20

    def setup(self):
        super().setup()
        self.connection.settimeout(30)  # The pages ask again every few seconds.
        self.wire = self.rfile

    def handle_one_request(self):
        self.rfile = self.wire
        super().handle_one_request()

    def finish(self):
        self.rfile = self.wire
        super().finish()

    def parse_request(self):
        if not super().parse_request():
            return False
        size, whole = self.headers.get('Content-Length', ''), False
        if self.command == 'POST' and not self.headers.get('Transfer-Encoding') and re.fullmatch('[0-9]{1,5}', size) and int(size) <= 16384:
            body = self.wire.read(int(size))  # Taken from the connection at once, also when the question is refused.
            whole, self.rfile = len(body) == int(size), io.BytesIO(body)
        if self.server.leaving or not whole and (self.command != 'GET' or size or self.headers.get('Transfer-Encoding')):
            self.close_connection = True  # What is left of a body that nobody read must not become the next question.
        return True

    def end_headers(self):
        if self.close_connection:
            self.send_header('Connection', 'close')
        super().end_headers()

    def zipped(self):
        return bool(re.search(r'(^|[\s,])gzip\s*(,|$)', self.headers.get('Accept-Encoding', '')))

    def send_script(self, path):
        content, small, name = script(path)
        kept = 'private, max-age=31536000, immutable' if self.path.partition('?')[2] == 'v=' + name else 'no-cache'
        self.send(200, small if self.zipped() else content, 'application/javascript',
                  [('Vary', 'Accept-Encoding')] + ([('Content-Encoding', 'gzip')] if self.zipped() else []), kept)

    def cookies(self):
        return self.headers.get('Cookie', '')

    @staticmethod
    def first_visit():
        """Before the account exists there is nothing to protect but the code from the log."""
        return settings.read('settings.json') is None

    def visitor(self):
        """Address for the sign-in lock. Only a configured reverse proxy may name the visitor."""
        source = self.client_address[0]
        try:
            if trusted_proxy(source):
                return str(ipaddress.ip_address(self.headers.get('Cf-Connecting-Ip', '')))
        except ValueError:
            pass
        return source

    def guard(self):
        """Same-site requests to a known host name only."""
        header = self.headers.get('Host', '').lower()
        if not host_allowed(header) and not (self.first_visit() and settings.is_domain(host_name(header))):
            raise admin_api.Problem(403, 'Tên miền này chưa được cho phép. Thêm vào WEB_HOSTS trong stack rồi cập nhật stack.')
        origin = self.headers.get('Origin')
        scheme = 'https' if self.secure_web() else 'http'
        if self.headers.get('Sec-Fetch-Site') == 'cross-site' or (origin is not None and origin != scheme + '://' + header):
            raise admin_api.Problem(403, 'Yêu cầu từ trang khác bị từ chối')

    def authorize(self):
        self.guard()
        if config() is None or not settings.signed_in(self.cookies()):
            raise admin_api.Problem(401, 'Hãy đăng nhập lại.')
        if self.command != 'GET' and self.headers.get('X-Admin-Request') != '1':
            raise admin_api.Problem(403, 'Admin request header required')
        if self.command != 'GET' and mover.frozen():
            raise admin_api.Problem(409, FROZEN)

    def send(self, status, body, kind='application/json', headers=(), kept='no-store'):
        body = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        for name, value in (('Content-Type', kind + '; charset=utf-8'), ('Content-Length', str(len(body))), ('Cache-Control', kept),
                            ('X-Content-Type-Options', 'nosniff'), ('X-Frame-Options', 'DENY'), ('Referrer-Policy', 'no-referrer'), *headers):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()  # Some answers are followed by a restart.

    def page(self, name='setup.html', headers=(), content=None, first=''):
        nonce = secrets.token_urlsafe(16)
        policy = ("default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; img-src data:; script-src 'nonce-%s'; "
                  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'" % nonce)
        self.send_page((content or (HERE / name).read_bytes()).replace(b'__NONCE__', nonce.encode()), [('Content-Security-Policy', policy), *headers], first)

    def together(self, page):
        """{question: answer} of everything in FIRST that is ready soon, each as if it was asked on its own."""
        found, pool = {}, ThreadPoolExecutor(6)
        asked = {pool.submit(Inside(self, path).ask): path for path in FIRST[page]}
        for done in wait(asked, FIRST_WAIT).done:
            if done.exception() is None and done.result() is not None:
                found[asked[done]] = done.result()
        pool.shutdown(wait=False, cancel_futures=True)
        return found

    def send_page(self, content, headers, first=''):
        """The compressed size tells nothing: a page repeats no text of the question, and another site cannot have it sent
        with the cookie. Answers of the API are not compressed."""
        content = named_scripts(content)
        if first:
            text = json.dumps(self.together(first), ensure_ascii=False).replace('<', '\\u003c')
            content = content.replace(b'<script', b'<script type="application/json" id="first">' + text.encode() + b'</script><script', 1)
        if self.zipped():
            content, headers = gzip.compress(content, 6), [('Content-Encoding', 'gzip'), ('Vary', 'Accept-Encoding'), *headers]
        self.send(200, content, 'text/html', headers)

    def backup_password(self):
        """Sent beside the file, in a header that can carry any text."""
        try:
            return base64.b64decode(self.headers.get('X-Backup-Password', ''), validate=True).decode('utf-8')
        except ValueError:
            return ''

    def secure_web(self):
        """Only a local reverse proxy may assert the external scheme."""
        return (isinstance(self.connection, ssl.SSLSocket) or
                trusted_proxy(self.client_address[0]) and
                self.headers.get_all('X-Forwarded-Proto', []) == ['https'])

    def new_cookie(self):
        cookie = '%s=%s; Path=/controller; HttpOnly; SameSite=Strict' % (settings.COOKIE, settings.open_session())
        return 'Set-Cookie', cookie + ('; Secure' if self.secure_web() else '')

    def step(self):
        if settings.read('settings.json') is None:
            return 'account'
        if not settings.signed_in(self.cookies()):
            return 'login'
        return 'done' if config() else 'install'

    def dispatch(self):
        path = self.path.partition('?')[0]
        if path == '/ready' and self.command == 'GET':
            return self.send(200 if healthy() else 503, {'ready': healthy()})
        try:
            if path == '/' and self.command == 'GET':
                self.path = '/'  # Mail and chat programs add their own parameters to links.
            if path in ('/install', '/settings') or (path == '/' and (self.step() != 'done' or mover.finished())):
                self.guard()
                return self.page(first='settings' if self.step() == 'done' and not mover.finished() else '')
            if path == '/share' and self.command == 'GET':  # Opened from a chat or mail, so another site may lead here.
                if not host_allowed(self.headers.get('Host', '').lower()):
                    raise admin_api.Problem(403, 'Tên miền này chưa được cho phép.')
                return self.page('share.html', [('X-Robots-Tag', 'noindex')])
            if path == '/guide' and self.command == 'GET':
                self.guard()
                return self.page(content=suite.shared('guide.html').replace(b'src="/guide.js"', b'data-api="/controller/api/guide" src="/guide.js"'))
            if path in SCRIPTS and self.command == 'GET':
                return self.send_script(path)
            if path == '/' and self.command == 'GET':
                self.authorize()
                return self.send_page((HERE / 'ui.html').read_bytes(), [('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")], 'main')
            if path.startswith('/api/'):
                self.guard()
                return self.api(path)
        except admin_api.Problem as exc:
            return self.send(exc.status, {'error': exc.message})
        except (Invalid, suite.Refused, wg_tunnel.Failed) as exc:
            if self.command == 'POST' and path in WEB_WORDS:
                try:
                    web_action('LỖI: không lưu được %s: %s' % (WEB_WORDS[path], exc))
                except (OSError, sqlite3.Error):
                    print('LỖI: không lưu được %s: %s' % (WEB_WORDS[path], exc), flush=True)
            return self.send(400, {'error': str(exc), **getattr(exc, 'more', {})})
        except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as exc:
            print('Lỗi web %s: %s' % (path, type(exc).__name__), flush=True)
            return self.send(500, {'error': 'Không thực hiện được (%s). Xem log container.' % type(exc).__name__})
        except Exception as exc:  # Not foreseen. The page still has to hear something.
            traceback.print_exc()
            return self.send(500, {'error': 'Lỗi trong chương trình (%s). Xem log container.' % type(exc).__name__})
        super().dispatch()

    def web_request(self):
        raw = self.path
        path, sep, query = raw.partition('?')
        if self.command == 'POST' and path.startswith('/api/'):
            key = (self.client_address[0], path)
            now = time.monotonic()
            bucket = getattr(self.server, '_web_rate', {})
            hits = [stamp for stamp in bucket.get(key, ()) if stamp > now - 60]
            if len(hits) >= 30:
                retry = max(1, int(hits[0] + 60 - now))
                return self.send(429, {'error': 'Quá nhiều yêu cầu. Hãy thử lại sau.'}, headers=[('Retry-After', str(retry))])
            bucket[key] = hits + [now]
            self.server._web_rate = bucket
        if path.startswith('/agent') or path.startswith('/controller/') and path[12:].startswith('/'):
            return self.send(404, {'error': 'Không tìm thấy'})
        if path == '/controller' or path == '/':
            return self.send(307, b'', headers=[('Location', '/controller/' + (sep + query if sep else ''))])
        if path.startswith('/controller/'):
            self.path = raw[len('/controller'):]
        elif path not in ('/ready', '/guide', '/guide.js'):
            if path.startswith(('/api/', '/admin/v1/')) or path in SCRIPTS or path in ('/install', '/settings', '/share'):
                return self.send(307, b'', headers=[('Location', '/controller' + raw)])
            return self.send(404, {'error': 'Không tìm thấy'})
        return self.dispatch()

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = web_request

    def api(self, path):
        step = self.step()
        if self.command == 'GET':
            if path == '/api/state':
                return self.send(200, {'step': 'moved' if step == 'done' and mover.finished() else step, **({'port': WEB['port']} if step == 'account' else {'version': version.VERSION} if step != 'login' else {})})
            if path == '/api/guide':
                return self.send(200, guide() if step == 'done' else {'role': 'controller', 'signed': False, 'web': {'port': WEB['port']}})
            if step in ('account', 'login'):
                return self.send(401, {'error': 'Hãy đăng nhập lại.'})
            if path == '/api/move' and step == 'install':
                return self.send(200, move_view())
            if path == '/api/scan' and step == 'install':
                return self.send(200, scan())
            if path == '/api/suite':
                return self.send(200, suite.status())
            if step == 'done' and path == '/api/windows-package':
                data = config()
                try:
                    if self.path.partition('?')[2] not in ('', 'mode=client'):
                        raise ValueError('Không có loại gói này.')
                    client = self.path.partition('?')[2] == 'mode=client'
                    content = windows_package.build(data['public_host'], data['port'], 'client' if client else '')
                except ValueError as exc:
                    raise Invalid(str(exc)) from None
                return self.send(200, content, 'application/zip', [('Content-Disposition', 'attachment; filename="wg-%s-windows-%s.zip"' % ('client' if client else 'agent', version.VERSION))])
            if step == 'done' and path == '/api/together' and self.path.partition('?')[2] in FIRST:
                return self.send(200, self.together(self.path.partition('?')[2]))
            if step == 'done' and path == '/api/flow':
                name = config()['interface']
                return flow.stream(self, lambda: flow.transfer(name), traffic.watched)
            if step == 'done' and path in GETS:
                return self.send(200, GETS[path]())
            return self.send(404, {'error': 'Không tìm thấy'})
        # A custom header cannot be sent by a form or by another site.
        if self.command != 'POST' or self.headers.get('X-Setup') != '1':
            return self.send(403, {'error': 'Yêu cầu không hợp lệ'})
        size = self.headers.get('Content-Length', '')
        if path == '/api/import-state' and step == 'install':
            if not size.isascii() or not size.isdigit() or not 0 < int(size) <= old_state.LIMIT:
                return self.send(413, {'error': 'File trống hoặc lớn hơn 64 MB.'})
            self.connection.settimeout(120)
            content, password = self.rfile.read(int(size)), self.backup_password()
            with LOCK:
                about, old = old_state.look(content, password)
                move = isinstance(about.get('move'), dict) and self.headers.get('X-Move') != 'skip'
                taken = None if move else old_state.take(content, STATE, password)
            return self.send(200, {'move': move_summary(about['move'], old)} if move else taken)
        if not size.isascii() or not size.isdigit() or int(size) > 16384:
            return self.send(413, {'error': 'Dữ liệu quá lớn'})
        try:
            form = json.loads(self.rfile.read(int(size)) or b'{}')
        except ValueError:
            form = None
        if not isinstance(form, dict):
            raise Invalid('Dữ liệu không hợp lệ')
        if step in ('account', 'login') and path not in ('/api/share', '/api/account', '/api/login'):
            return self.send(401, {'error': 'Hãy đăng nhập lại.'})
        if path not in suite.ACTIONS:
            form = typed(path, form)
        if path == '/api/share' and config():  # The only call that needs no account: the link itself is the secret.
            answer = peer_share.read(config(), form.get('token'), form.get('open') is True)
            if 'config' in answer:
                audit('peer_share_opened', answer['wg_ip'], {'source': self.visitor()})
            return self.send(200, answer)
        if path in ('/api/account', '/api/login'):
            if path == '/api/account':
                name = host_name(self.headers.get('Host', ''))
                create_account(form, '' if host_allowed(name) else name)
            else:
                saved = settings.read('settings.json')
                if saved is None:
                    raise Invalid('Chưa có tài khoản. Hãy tải lại trang.')
                settings.sign_in(saved['auth'], str(form.get('username', '')), str(form.get('password', '')), self.visitor(), self.visitor() != self.client_address[0], form.get('code'))
            return self.send(200, {'ok': True}, headers=[self.new_cookie()])
        if path == '/api/share':  # Before the installation there is nothing to show.
            return self.send(401 if step in ('account', 'login') else 400, {'error': peer_share.GONE})
        if path == '/api/password':
            change_password(form, self.visitor(), self.visitor() != self.client_address[0])
            web_action('Đã đổi mật khẩu trang quản trị')
            return self.send(200, {'ok': True}, headers=[self.new_cookie()])
        if path == '/api/two-factor' and step == 'done':
            return self.send(200, two_factor(form, self.visitor(), self.visitor() != self.client_address[0], self.cookies()))
        if path == '/api/backup-file' and step == 'done':
            content = daily_backup.sealed(form.get('name'), str(form.get('password') or ''))
            audit('backup_made', config()['address'], {'source': self.visitor()})
            return self.send(200, content, 'application/octet-stream', [('Content-Disposition', 'attachment; filename="wg-backup.wgbackup"')])
        if path == '/api/logout':
            settings.close_session(self.cookies())
            secure = '; Secure' if self.secure_web() else ''
            expired = '%s=; Path=/controller; HttpOnly; SameSite=Strict; Max-Age=0%s' % (settings.COOKIE, secure)
            return self.send(200, {'ok': True}, headers=[('Set-Cookie', expired)])
        if path == '/api/key' and step == 'done':
            data = config()
            return self.send(200, {'key': data['key'], 'code': connection_code.encode(data['public_host'], data['port'], data['key'])})
        if path in suite.ACTIONS:
            result = suite.ACTIONS[path](form)
            self.send(200, result)
            if result.get('restart'):
                print('Khởi động lại để đổi bản', flush=True)
                STOPPING.set()
                threading.Thread(target=self.server.shutdown, daemon=True).start()
            return None
        if path == '/api/backup' and step == 'done':
            content, shared, whole, movable = mover.export(config(), str(form.get('password') or ''))
            BACKED['at'] = time.monotonic()
            audit('backup_made', config()['address'], {'interface_key': whole, 'for_move': movable, 'source': self.visitor()})
            return self.send(200, content, 'application/octet-stream', [('Content-Disposition', 'attachment; filename="wg-controller.wgbackup"'), ('X-Interface-Key', 'yes' if whole else 'no'), ('X-Preshared', str(shared)), ('X-Movable', 'yes' if movable else 'no')])
        if path == '/api/share-peer' and step == 'done':
            return self.send(200, share_peer(form, self.headers.get('Host', '')))
        action = (POSTS if step == 'install' else INSTALLED_POSTS).get(path)
        if step == 'done' and mover.frozen() and path not in MOVE_POSTS:
            raise Invalid(FROZEN)
        if action is None:
            return self.send(404, {'error': 'Không tìm thấy'})
        result = action(form)
        self.send(200, result)
        if result.get('restart'):
            print('Mở lại trang web với cài đặt mới', flush=True)
            threading.Thread(target=self.server.shutdown, daemon=True).start()


class Inside(Handler):
    """One of the questions of a page, answered without a connection of its own but with the same checks."""
    def __init__(self, outer, path):
        self.server, self.headers, self.client_address, self.connection = outer.server, outer.headers, outer.client_address, outer.connection
        self.command, self.path, self.answer = 'GET', path, None

    def send(self, status, body, *more, **options):
        self.answer = body if status == 200 and isinstance(body, dict) else None

    def reply(self, status, data, etag=None):
        self.answer = data if status == 200 else None

    def ask(self):
        self.dispatch()
        return self.answer


class Server(suite.WebServer):
    allow_reuse_address = os.name == 'posix'
    leaving = False

    def shutdown(self):
        self.leaving = True  # A connection that is still open must not go on with the settings of before.
        super().shutdown()

    def verify_request(self, request, address):
        source = ipaddress.ip_address(address[0])
        return source.is_loopback or not WEB['allow'] or any(source in ipaddress.ip_network(n) for n in WEB['allow'])

    def finish_request(self, request, address):
        """One port: HTTPS from anywhere, plain HTTP only from this machine (SSH tunnel, local proxy)."""
        request.settimeout(10)
        if request.recv(1, socket.MSG_PEEK) == b'\x16' and WEB['tls']:
            with WEB['tls'].wrap_socket(request, server_side=True) as secure:
                return super().finish_request(secure, address)
        if ipaddress.ip_address(address[0]).is_loopback:
            return super().finish_request(request, address)
        found = re.search(rb'\r\nhost: *([a-z0-9.-]+(?::\d+)?)\r\n', request.recv(4096), re.I)
        if found:
            request.sendall(b'HTTP/1.1 308 Permanent Redirect\r\nLocation: https://' + found[1] +
                            b'/\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')

    def handle_error(self, request, address):
        pass  # Broken connections and refused certificates.


def choose_port():
    if FIXED_PORT:
        return settings.port(FIXED_PORT, 'VPS_WEB_PORT')
    saved = (settings.read('web.json') or {}).get('port')
    if saved and host.port_free(saved):
        return saved
    if saved:
        print('Port web %d đang bị chiếm, chọn port khác' % saved, flush=True)
    port = host.random_port()
    settings.write('web.json', {'port': port})
    return port


def open_web(port):
    web = web_settings()
    WEB.update(web, port=port, tls=None, fingerprint='', address='')
    if web['public']:
        WEB['address'] = (settings.read('settings.json') or {}).get('public_host') or host.public_address()[0]
        WEB['tls'], WEB['fingerprint'] = tls.context(WEB['address'])
    server = Server(('0.0.0.0' if web['public'] else '127.0.0.1', port), Handler)
    server.store, server.token = STORE, ''
    print('WEB: http://127.0.0.1:%d (chỉ trong VPS)' % port, flush=True)
    print('  Mở từ máy của bạn: ssh -L %d:127.0.0.1:%d USER@IP-VPS  rồi vào http://127.0.0.1:%d' % (port, port, port), flush=True)
    if web['public']:
        print('  Từ Internet: https://%s:%d' % (WEB['address'] or 'IP-VPS', port), flush=True)
        print('  Vân tay chứng chỉ SHA-256: ' + WEB['fingerprint'], flush=True)
    return server


STORE = admin_api.Store(DB)


def healthy():
    return config() is None or mover.finished() or (len(CHILDREN) == 2 and all(c.alive() for c in list(CHILDREN.values())))


def private_files():
    """The database holds private keys of clients: nobody but the owner may read this folder."""
    os.umask(0o077)  # Also for the files the two programs make.
    if not DATA.is_dir():
        return
    try:
        os.chmod(DATA, 0o700)
        for path in DATA.iterdir():
            if path.is_file() and not path.is_symlink():
                os.chmod(path, 0o600)
    except FileNotFoundError:
        pass  # A temporary file that was just replaced.
    except OSError:
        print('Không siết được quyền thư mục data. Trên VPS, hãy chạy: sudo chown -R root:root và chmod 700 cho thư mục dữ liệu.', flush=True)


def run():
    try:
        (STATE / '.write-test').touch()
        (STATE / '.write-test').unlink()
    except OSError as exc:
        raise SystemExit('Không ghi được thư mục /state: ' + type(exc).__name__)
    private_files()
    os.environ.setdefault('ADMIN_HOST_ONLY_GATEWAYS', '')
    os.environ['ADMIN_GATEWAY_ROLES_ENABLED'] = '1'
    saved = settings.read('settings.json') or {}
    TRUSTED.update(saved.get('trusted', ()))
    if 'host_only' in saved:
        apply_host_only(saved)
    os.environ['ADMIN_RUNTIME_DIR'] = str(RUNTIME)
    finish_leaving()
    port = choose_port()
    WEB['port'] = port
    if settings.read('settings.json') is None:
        new_code()
        threading.Thread(target=repeat_code, daemon=True).start()
    elif config():
        if mover.finished():
            print('Controller đã chuyển sang %s. VPS này không còn quản lý máy nào, chỉ trả lời về lần chuyển.' % mover.role('old')['wanted']['host'], flush=True)
            start_children(config(), 'controller')
        else:
            start_children(config())
    if mover.role('new').get('stage') == 'asking' and config():  # Stopped just after the installation.
        mover.write(mover.MINE, dict(mover.role('new'), stage='running'))
    if mover.role('new').get('stage') in ('asking', 'running'):
        try:
            begin_moving()
        except Invalid as exc:  # A port is taken: say so on the page instead of not starting.
            mover.fail(str(exc))
    threading.Thread(target=link_presence.poll, args=(STORE.presence, RUNTIME / 'wg-runtime-status.json',
                                                           DATA / 'controller-agent-acks.json', STOPPING), daemon=True).start()
    threading.Thread(target=watch_firewall, daemon=True).start()
    threading.Thread(target=take_care, daemon=True).start()
    while not STOPPING.is_set():
        server = open_web(port)

        def stop(*_):
            STOPPING.set()
            threading.Thread(target=server.shutdown, daemon=True).start()
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, stop)
        server.serve_forever(0.3)
        server.server_close()
    stop_children()
    suite.relaunch()


if __name__ == '__main__':
    run()
