"""A whole installation on this computer: the real programs of the Controller and of agents, with a pretended WireGuard.

Every machine keeps its interfaces in a JSON file, see pretend_linux. Nothing real is changed: `wg`, `ip`, `iptables` and
the Windows tools never run. What a real network does (handshakes, NAT, firewalls) is not shown by this.
"""
import base64
import http.client
import json
import os
from pathlib import Path
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
from urllib.parse import quote
import urllib.request

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO / 'app/common')]
import process
import totp

PASSWORD = 'long enough 1'
NETWORK = '10.66.0'


def free_port():
    """Far from each other: an agent takes the next ones for the pages of its interfaces, and several systems run at once.
    Below 32768: Linux gives the ones above to outgoing connections, and then the Controller finds its port in use."""
    taken = Path(tempfile.gettempdir()) / 'wg-suite-ports'
    taken.mkdir(exist_ok=True)
    while True:
        port = random.randrange(20000, 32700, 20)
        mark = taken / str(port)
        try:
            if mark.exists() and time.time() - mark.stat().st_mtime > 1800:
                mark.unlink()  # Of a run that is over.
            mark.touch(exist_ok=False)  # No other system of this moment gets it.
            with socket.socket() as probe:
                if os.name == 'nt':
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                probe.bind(('0.0.0.0', port))
            return port
        except OSError:
            continue


def wait(look, seconds=40, what=''):
    end, last = time.time() + seconds, None
    while time.time() < end:
        try:
            found = look()
            if found:
                return found
        except (AssertionError, OSError, KeyError, IndexError, StopIteration, ValueError, http.client.HTTPException) as exc:
            last = exc
        time.sleep(0.1)
    raise AssertionError('Hết %d giây: %s %r' % (seconds, what or 'chưa thấy kết quả', last))


class Refused(AssertionError):
    def __init__(self, path, status, answer):
        super().__init__('%s %s %s' % (path, status, answer))
        self.status, self.answer = status, answer


class Browser:
    front_ports = set()
    controller_ports = set()

    def __init__(self, port):
        self.port, self.cookie, self.headers = port, '', {}
        self.front, self.interfaces = port in self.front_ports, {}
        self.controller = port in self.controller_ports

    def endpoint(self, path, port=None):
        if getattr(self, 'controller', False) and path not in ('/guide', '/guide.js', '/ready') and not path.startswith('/controller/'):
            path = '/controller' + path
        if not self.front:
            return 'http://127.0.0.1:%d%s' % (port or self.port, path)
        if port and port != self.port:
            if port not in self.interfaces:
                self('/api/interfaces')
            name = self.interfaces[port]
            path = '/agent/i/' + quote(name, safe='') + path
        elif path.startswith('/api/') or path in ('/suite.js', '/settings.js'):
            path = '/agent' + path
        return 'http://127.0.0.1:%d%s' % (self.port, path)

    def __call__(self, path, body=None, port=None, method=None, **headers):
        """The answer, or Refused."""
        given = {'X-Setup': '1', 'X-Admin-Request': '1', 'Content-Type': 'application/json', 'Cookie': self.cookie, **self.headers, **{k.replace('_', '-'): v for k, v in headers.items()}}
        request = urllib.request.Request(self.endpoint(path, port), headers=given, method=method, data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                if answer.headers.get('Set-Cookie'):
                    self.cookie = answer.headers['Set-Cookie'].split(';')[0]
                self.etag, text = answer.headers.get('ETag'), answer.read()
                result = json.loads(text) if 'json' in answer.headers['Content-Type'] else text.decode('utf-8', 'replace')
                if self.front and path == '/api/interfaces' and isinstance(result, dict):
                    self.interfaces.update({i['port']: i['interface'] for i in result.get('interfaces', ()) if i.get('port')})
                return result
        except urllib.error.HTTPError as exc:
            text = exc.read().decode('utf-8', 'replace')
            raise Refused(path, exc.code, json.loads(text) if text.startswith('{') else text) from None

    def listen(self, path, count, port=None):
        """The next events of a page that is pushed to, with the seconds until each."""
        start, found = time.monotonic(), []
        request = urllib.request.Request(self.endpoint(path, port), headers={'Cookie': self.cookie})
        with urllib.request.urlopen(request, timeout=20) as answer:
            assert answer.headers['Content-Type'].startswith('text/event-stream')
            while len(found) < count:
                line = answer.readline().decode()
                assert line, 'luồng dừng sớm'
                if line.startswith('data: '):
                    found.append((time.monotonic() - start, json.loads(line[6:])))
        return found

    def refused(self, *args, **more):
        """What an answer with an error said."""
        try:
            self(*args, **more)
        except Refused as exc:
            return exc.answer
        raise AssertionError('Không bị từ chối: %s' % (args,))

    def login(self, password=PASSWORD, **more):
        return self('/api/login', {'username': 'admin', 'password': password, **more})


class Machine:
    """One computer with one program of the suite."""
    def __init__(self, folder, name, program, windows=False, **environment):
        self.folder, self.name, self.program, self.windows, self.environment = Path(folder), name, program, windows, environment
        self.state, self.wireguard = self.folder / name, self.folder / (name + '.json')
        self.state.mkdir(parents=True, exist_ok=True)
        if not self.wireguard.exists():
            self.wireguard.write_text('{}')
        self.port, self.process = free_port(), None
        self.now = True  # False for the version before this one.
        self.web = Browser(self.port)

    def start(self, _retried=False):
        self.web.front = self.now and (self.windows or self.environment.get('WG_MODE') == 'agent')
        self.web.controller = self.now and self.environment.get('WG_MODE') == 'controller'
        if self.web.controller:
            Browser.controller_ports.add(self.port)
        if self.web.front:
            Browser.front_ports.add(self.port)
        temporary = self.folder / (self.name + '-tmp')
        temporary.mkdir(exist_ok=True)
        (self.folder / (self.name + '.pids')).mkdir(exist_ok=True)
        environment = dict(os.environ, PYTHONPATH=str(HERE / ('pretend_windows' if self.windows else 'pretend_linux')), PYTHONUTF8='1', PYTHONDONTWRITEBYTECODE='1', TMP=str(temporary), TEMP=str(temporary), TMPDIR=str(temporary),
                           WGFILE=str(self.wireguard), PIDS=str(self.folder / (self.name + '.pids')), PORT_OF_PAGE=str(self.port),
                           **({} if self.now else {'CALM': '1'}), **{k: v.replace('PORT_OF_PAGE', str(self.port)) for k, v in self.environment.items()})
        with open(self.folder / (self.name + '.log'), 'ab') as log:
            log.write(('Test web port: %d\n' % self.port).encode('ascii'))
            log.flush()
            self.process = subprocess.Popen([sys.executable, '-B', '-u', str(self.program)], env=environment, stdout=log, stderr=log)
        # Parallel scenarios can lose the probe-to-bind race on Windows.  A
        # process that exits immediately has not served any state yet, so
        # retry once with a newly reserved port instead of reporting a false
        # product failure.
        time.sleep(0.15)
        if self.process.poll() is not None and not _retried:
            self.port = free_port()
            self.web.port = self.port
            return self.start(True)
        return self

    def stop(self):
        """Only processes that named themselves in the folder of this machine. The first one is the parent of the others."""
        numbers = self.folder / (self.name + '.pids')
        if self.process:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=10)
        for _ in range(3):
            for file in list(numbers.glob('*')) if numbers.exists() else []:
                try:
                    process.end(file)
                    file.unlink(missing_ok=True)
                except (OSError, ValueError):
                    pass  # It is signing just now; the next round sees it.
            time.sleep(0.2)

    def log(self):
        files = (self.folder / (self.name + '.log'), self.state / 'logs/agent.log')
        return ''.join(f.read_text('utf-8', 'replace') for f in files if f.exists())

    def account(self):
        code = wait(lambda: re.findall(r'MÃ CÀI ĐẶT: (\d{8})', self.log()), what='mã cài đặt của ' + self.name)[-1]
        self.wait_page()  # The code may be in the log before the page answers.
        self.web('/api/account', {'code': code, 'username': 'admin', 'password': PASSWORD})

    def wait_page(self):
        wait(lambda: self.web('/') or True, what='trang của ' + self.name)

    def interfaces(self):
        for _ in range(200):
            try:
                return json.loads(self.wireguard.read_text())
            except (OSError, ValueError):
                time.sleep(0.005)

    def networks(self, interface, key):
        return set(self.interfaces()[interface]['peers'].get(key, '').split(','))

    def routes(self):
        path = Path(str(self.wireguard) + '.routes')
        return set(json.loads(path.read_text())) if path.exists() else set()


class Phone:
    """An authenticator app that never shows a code twice."""
    def __init__(self, secret):
        self.secret, self.last = secret, 0

    def code(self):
        while True:
            now, past = divmod(time.time(), totp.STEP)
            now = int(now)
            step = max(self.last + 1, now - 1 if past < totp.STEP - 10 else now)  # The one before is over as soon as the next begins.
            if step <= now + 1:
                self.last = step
                return totp.code(self.secret, step)
            time.sleep(0.5)


class System:
    @staticmethod
    def _one_port_source(source, windows):
        """Versions 146+ route agent/controller pages through their shared prefix."""
        path = Path(source) / ('windows/app/version.py' if windows else 'app/common/version.py')
        try:
            version = re.search(r"^VERSION = '([^']+)'", path.read_text(encoding='utf-8'), re.M)[1]
            return int(re.match(r'(?:beta)?(\d+)', version)[1]) >= 146
        except (OSError, AttributeError, IndexError, TypeError, ValueError):
            return source == REPO

    def __init__(self, folder, windows=False, controller=REPO, agent=REPO):
        self.folder, self.windows, self.agent_source, self.machines = Path(folder), windows, Path(agent), []
        self.controller_source = Path(controller)
        self.agent_one_port = self._one_port_source(self.agent_source, windows)
        self.controller_one_port = self._one_port_source(self.controller_source, False)
        self.started = time.time()
        self.controller = self.add('vps', Path(controller) / 'app/launch.py', WG_SUITE_STATE=str(self.folder / 'vps'), WG_MODE='controller', WEB_PORT='PORT_OF_PAGE', WEB_BIND='127.0.0.1')
        self.vps, self.sync = self.controller.web, free_port()

    def add(self, name, program, windows=False, **environment):
        machine = Machine(self.folder, name, program, windows, **environment)
        machine.now = self.agent_one_port if name != 'vps' else self.controller_one_port
        self.machines.append(machine)
        return machine

    def agent(self, name, windows=None):
        """Another computer with an agent."""
        if self.windows if windows is None else windows:
            program = self.folder / 'program'
            if not program.exists():
                shutil.copytree(self.agent_source / 'windows/app', program)
            state = str(self.folder / name)
            return self.add(name, program / 'service.py', True, WG_AGENT_STATE=state, NAS_STATE_DIR=state, NAS_WEB_PORT='PORT_OF_PAGE')
        return self.add(name, self.agent_source / 'app/launch.py', WG_SUITE_STATE=str(self.folder / name), WG_MODE='agent', WEB_PORT='PORT_OF_PAGE', WEB_BIND='127.0.0.1')

    def close(self):
        for machine in self.machines:
            machine.stop()

    def said(self, *words):
        print('%5.0fs' % (time.time() - self.started), *words, flush=True)

    # --- The Controller
    def install(self):
        self.controller.start().account()
        self.vps('/api/make-interface', {'address': NETWORK + '.1/24', 'udp_port': str(free_port()), 'name': 'vpntest', 'forward': True})
        result = self.vps('/api/install', {'public_host': '127.0.0.1', 'port': self.sync, 'agents': '', 'web_public': False, 'web_allow': '', 'web_hosts': '', 'interface': 'vpntest', 'network': NETWORK + '.0/24',
                                         'import': False, 'key': ''})
        assert result['ok'], [step for step in result['steps'] if not step['ok']]

    def restart_controller(self, password=PASSWORD):
        self.controller.start()
        wait(lambda: self.vps.login(password), what='VPS chạy lại')

    def device(self, label, number):
        self.vps('/api/create-peer', {'label': label, 'wg_ip': '%s.%d' % (NETWORK, number)})
        return wait(lambda: self.peer('%s.%d' % (NETWORK, number)), what='thiết bị mới')

    def peer(self, ip):
        return next({'wg_ip': p['wg_ip'], 'public_key': p['public_key']} for p in self.vps('/admin/v1/peers')['peers'] if p['wg_ip'] == ip)

    def link(self, gateway, peer, networks):
        """AllowedIPs of a peer on a gateway, like the dialog of the page saves them."""
        path = '/admin/v1/links/%s/%s' % (gateway, peer)
        self.vps(path)
        self.vps(path, {'allowed_ips': networks}, method='PUT', If_Match=self.vps.etag)

    def applied(self, gateway, peer):
        return next(l for l in self.vps('/admin/v1/peers/%s/detail' % peer)['links'] if l['gateway'] == gateway)['applied']

    def extras(self, name, ip=None, rows='machines'):
        found = self.vps('/api/extras')[name]
        return found if ip is None else next(m for m in (found if isinstance(found, list) else found[rows]) if m['wg_ip'] == ip)

    def absent(self, address, away=True):
        """The VPS hears nothing of this machine any more."""
        path = Path(str(self.controller.wireguard) + '.dead')
        path.write_text(address + '/32') if away else path.unlink()


class Gateway:
    """A NAS or a Windows computer that joined with an interface of its own."""
    def __init__(self, system, name='nas'):
        self.system, self.machine = system, system.agent(name)
        self.web = self.machine.web

    def request(self):
        self.machine.start().account()
        self.web('/api/join', {'controller': '127.0.0.1', 'port': self.system.sync, 'listen_port': str(free_port()), 'keepalive': ''})
        return wait(lambda: self.system.vps('/api/requests')['requests'], what='yêu cầu tham gia')[0]

    def approved(self, request, **choice):
        self.system.vps('/api/approve', {'id': request['id'], 'approve': True, 'grant_all': True, **choice})
        return self.finish()

    def finish(self):
        made = wait(lambda: self.join_state(), what='interface mới')
        self.page, self.interface, self.ip = made['page'], made['interface'], made['wg_ip']
        chosen = '%s|%s' % (self.interface, self.ip)
        ask = lambda path, body=None: self.web('/install/' + path, body, port=self.page)
        wait(lambda: ask('state'))
        ask('find', {'selection': chosen})
        wait(lambda: ask('test', {'controller': '127.0.0.1', 'port': self.system.sync, 'key': '', 'selection': chosen, 'role': 'gateway', 'sync_interval': 2, 'persistent_keepalive': 2})['ok'], what='bước kiểm tra')
        ask('save', {'mode': 'active', 'stopped': True})
        self.key = self.system.peer(self.ip)['public_key']
        self.wait_ok()
        return self

    def join_state(self):
        state = self.web('/api/join')
        if state['state'] == 'failed':
            raise SystemExit('Không vào được: ' + state['message'])
        return state if state.get('page') else None

    def ok(self):
        return any(i.get('state') == 'ok' for i in self.web('/api/interfaces')['interfaces'])

    def wait_ok(self):
        wait(self.ok, 60, 'agent đồng bộ')
        wait(lambda: self.web('/console', port=self.page), 60, 'trang interface sẵn sàng')

    def restart(self, password=PASSWORD):
        self.machine.stop()
        self.machine.start()
        wait(lambda: self.web.login(password), what='agent chạy lại')
        self.wait_ok()

    def networks(self, peer):
        return self.machine.networks(self.interface, peer['public_key'])

    def manual(self, body=None):
        """The networks that are set by hand, or a change of them."""
        token = re.findall(r"'X-CSRF-Token':'([^']+)'", self.web('/database', port=self.page))[-1]
        return self.web('/settings/routes', body, port=self.page, X_CSRF_Token=token)


def ready(folder, windows=False, **sources):
    """A Controller, one gateway and two devices."""
    system = System(folder, windows, **sources)
    try:
        system.install()
        lan, store = system.device('Lan', 50), system.device('Kho', 77)  # First: a gateway without devices only waits.
        gateway = Gateway(system)
        gateway.approved(gateway.request(), wg_ip='', label='NAS nhà')
        wait(lambda: store['public_key'] in gateway.machine.interfaces()[gateway.interface]['peers'], what='thiết bị trên gateway')
        wait(lambda: system.vps('/api/gateway-ports')['addresses'][gateway.ip]['why'] == '', what='báo cáo của agent')
    except BaseException:
        system.close()
        raise
    system.said('sẵn sàng: Controller, gateway %s, hai thiết bị' % gateway.ip)
    return system, gateway, lan, store


def key():
    return base64.b64encode(os.urandom(32)).decode()
