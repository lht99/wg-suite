"""What both sides share: the web server, the record of this installation, and changing between VPS and NAS.

/state/suite.json says which folder is in use: /state itself, or /state/v2 on machines that were once moved there.
The data that such a move left behind can be deleted on the web page.
"""
from http.server import ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import threading
import time

import version

APP = Path(__file__).resolve().parents[1]
ROOT = Path(os.environ.get('WG_SUITE_STATE', '/state'))
FOLDER = 'v2'
LOCK = threading.RLock()
RESTART = threading.Event()
DATABASE_PARTS = ('-wal', '-shm', '-journal')


class WebServer(ThreadingHTTPServer):
    """No visitor can take every thread. Programs on this machine, for example a proxy, count only for the whole."""
    MAX_OPEN, MAX_PER_SOURCE = 128, 32
    allow_reuse_address = os.name == 'posix'  # On Windows this would let two programs answer at the same port.
    request_queue_size = 64  # Linux lets a visitor wait a whole second when this is full, and a page opens several connections.

    def __init__(self, *args, **more):
        self.open, self.open_lock = {}, threading.Lock()
        super().__init__(*args, **more)

    def process_request(self, request, address):
        source = address[0]
        with self.open_lock:
            busy = sum(self.open.values()) >= self.MAX_OPEN or not source.startswith('127.') and self.open.get(source, 0) >= self.MAX_PER_SOURCE
            if not busy:
                self.open[source] = self.open.get(source, 0) + 1
        if busy:
            return self.shutdown_request(request)
        super().process_request(request, address)

    def server_bind(self):
        """After a restart the program before this one may still be ending. Windows gives its port back a moment later."""
        for _ in range(20 if os.name == 'nt' else 0):
            try:
                return super().server_bind()
            except OSError:
                time.sleep(0.2)
        super().server_bind()

    def finish_request(self, request, address):
        """Read what is left of a request that was refused early. Closing over it would cut the connection, and the browser
        would never see the reason."""
        super().finish_request(request, address)
        try:
            request.shutdown(socket.SHUT_WR)
            request.settimeout(0.5)
            left = 1024 * 1024
            while left > 0 and (part := request.recv(65536)):
                left -= len(part)
        except OSError:
            pass  # The visitor has gone.

    def handle_error(self, request, address):
        if not isinstance(sys.exception(), ConnectionError):  # A browser that hung up is not a fault.
            super().handle_error(request, address)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            with self.open_lock:
                self.open[address[0]] -= 1
                if not self.open[address[0]]:
                    del self.open[address[0]]


def put_in_place(temporary, path):
    """Replace a file at once. Linux never refuses this; Windows does while another process is reading the file."""
    for _ in range(500 if os.name == 'nt' else 0):
        try:
            return os.replace(temporary, path)
        except PermissionError:
            time.sleep(0.01)
    os.replace(temporary, path)


def read_text(path, encoding='utf-8'):
    """Of a file that another process may replace just now. Windows refuses to open it in that moment."""
    for _ in range(500 if os.name == 'nt' else 0):
        try:
            return Path(path).read_text(encoding=encoding)
        except PermissionError:
            time.sleep(0.01)
    return Path(path).read_text(encoding=encoding)


def tell(what, detail='', error=None):
    """One line for something that a person did on a web page. Never a password or a key."""
    print(version.now(), ('LỖI: không làm được: %s%s: %s' % (what, ' ' + detail if detail else '', error) if error is not None else 'Đã làm: %s%s' % (what, ' ' + detail if detail else '')), flush=True)


class Refused(ValueError):
    pass


def read():
    try:
        data = json.loads(read_text(ROOT / 'suite.json'))
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or data.get('mode') not in ('controller', 'agent') or not isinstance(data.get('settings'), dict):
        raise ValueError('suite.json')
    return data


def write(data):
    fd, name = tempfile.mkstemp(dir=ROOT, prefix='.suite')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        put_in_place(name, ROOT / 'suite.json')
    except BaseException:
        os.unlink(name)
        raise


def size(path):
    files = [path] if path.is_file() else [p for p in path.rglob('*') if p.is_file() and not p.is_symlink()]
    return sum(p.stat().st_size for p in files)


def installed(mode, folder):
    if mode == 'agent':
        return any((folder / i['interface'] / 'agent.db').is_file() for i in instances(folder))
    try:
        return bool(json.loads(read_text(folder / 'settings.json')).get('interface'))
    except (FileNotFoundError, ValueError):
        return False


def instances(folder):
    try:
        return json.loads(read_text(folder / 'manager.json'))['instances']
    except (FileNotFoundError, ValueError, KeyError):
        return []


def leftovers(data):
    """Old data that the next edition no longer reads: only what was copied, and the import folder."""
    if data.get('homes'):
        return []
    names = list(data.get('copied', ())) if data.get('folder') == FOLDER else []
    home = ROOT / data.get('folder', '')
    if installed(data['mode'], home):
        names.append('import')
    names += [n + part for n in names for part in DATABASE_PARTS]
    return [n for n in dict.fromkeys(names) if n not in ('suite.json', FOLDER) and '/' not in n and '\\' not in n
            and n not in ('.', '..') and (ROOT / n).exists() and not (ROOT / n).is_symlink()]


def clean(form=None):
    with LOCK:
        data = read()
        names = leftovers(data)
        if not names:
            raise Refused('Không còn gì để dọn.')
        if (form or {}).get('names') != names:
            raise Refused('Danh sách đã thay đổi. Hãy xem lại trước khi xóa.')
        for name in names:
            shutil.rmtree(ROOT / name) if (ROOT / name).is_dir() else (ROOT / name).unlink()
        print('Đã dọn dữ liệu bản cũ: ' + ', '.join(names), flush=True)
        return status()


def status():
    data = read()
    if not data:
        return {'enabled': False}
    names = leftovers(data)
    return {'version': version.VERSION, 'enabled': bool(names), 'other_mode': MODES[data['mode']], 'other_data': MODES[data['mode']] in data.get('homes', {}),
            'mode': data['mode'],
            'leftovers': [{'name': n, 'size': size(ROOT / n)} for n in names]}


MODES = {'controller': 'agent', 'agent': 'controller'}


def change_mode(form=None):
    """Use this machine in the other role. Each role has its own folder, so nothing is lost and it can be undone."""
    with LOCK:
        data = read()
        if not data:
            raise Refused('Chưa đổi chế độ được lúc này.')
        old, new = data['mode'], MODES[data['mode']]
        if (form or {}).get('mode') != new:
            raise Refused('Chế độ đã thay đổi. Hãy tải lại trang.')
        homes = data.setdefault('homes', {})
        homes[old] = {'folder': data.get('folder', ''), 'settings': data['settings']}
        target = homes.pop(new, None) or {'folder': 'mode-' + new, 'settings': {}}
        stack = os.environ.get('WG_MODE', '').strip().lower()
        data.update(mode=new, stop=homes[old]['folder'], **target)
        data.pop('stack_mode', None)
        if stack and stack != new:
            data['stack_mode'] = stack  # The web page wins until somebody edits the stack.
        write(data)
        RESTART.set()
        print('Đổi chế độ: %s → %s' % (old, new), flush=True)
        return {'restart': True, 'where': address_after(new, target['settings'])}


def address_after(mode, saved):
    """Where the page of the other role opens."""
    given = lambda *names: next((os.environ[n].strip() for n in names if os.environ.get(n, '').strip()), '')
    original = {k: v for k, v in json.loads(os.environ.get('WG_SUITE_ORIGINAL', '{}')).items() if v}
    port = original.get('WEB_PORT') or given('WEB_PORT') or saved.get('port') or ''
    if mode == 'controller':
        return {'port': port, 'url': 'http://127.0.0.1:%s' % port if port else ''}
    bind = original.get('WEB_BIND') or given('WEB_BIND') or saved.get('bind') or ''
    if not bind:
        try:
            spec = importlib.util.spec_from_file_location('launch', APP / 'launch.py')
            launch = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(launch)
            bind = launch.lan_address()
        except Exception:
            bind = ''  # The log names it.
    return {'port': port, 'url': 'http://%s:%s' % (bind, port) if bind and port else ''}


ACTIONS = {'/api/suite/clean': clean, '/api/suite/mode': change_mode}


def shared(name):
    """A page or script that both sides serve."""
    return Path(__file__).with_name(name).read_bytes()


def script():
    return shared('suite.js')


def relaunch():
    """Start again through launch.py with the variables the stack gave."""
    if RESTART.is_set():
        sys.stdout.flush()
        original = json.loads(os.environ.get('WG_SUITE_ORIGINAL', '{}'))
        env = {k: v for k, v in os.environ.items() if k not in original}
        env.update({k: v for k, v in original.items() if v is not None})
        os.execve(sys.executable, [sys.executable, '-B', '-u', str(APP / 'launch.py')], env)
