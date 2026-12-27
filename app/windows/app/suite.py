"""Moves an installation to the next edition: copy, test on the copy, switch, clean up.

/state holds the data in use today. The next edition works in /state/v2, so the original
stays untouched until the user deletes it. /state/suite.json remembers where we are.
"""
from contextlib import closing
from http.server import ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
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
NOT_COPIED = {'program', 'suite.json', FOLDER, FOLDER + '.new', 'import'}
DATABASE_PARTS = ('-wal', '-shm', '-journal')
TEST_VALID = 1800  # A test older than this has to be repeated.
STARTS = 3  # Starts of the next edition that may fail before the current one returns.


class WebServer(ThreadingHTTPServer):
    """No visitor can take every thread. Programs on this machine, for example a proxy, count only for the whole."""
    MAX_OPEN, MAX_PER_SOURCE = 128, 32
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

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            with self.open_lock:
                self.open[address[0]] -= 1
                if not self.open[address[0]]:
                    del self.open[address[0]]


def tell(what, detail='', error=None):
    """One line for something that a person did on a web page. Never a password or a key."""
    print(version.now(), ('LỖI: không làm được: %s%s: %s' % (what, ' ' + detail if detail else '', error) if error is not None else 'Đã làm: %s%s' % (what, ' ' + detail if detail else '')), flush=True)


class Refused(ValueError):
    pass


def read():
    try:
        data = json.loads((ROOT / 'suite.json').read_text(encoding='utf-8'))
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
        os.replace(name, ROOT / 'suite.json')
    except BaseException:
        os.unlink(name)
        raise


def hybrid():
    return (APP / 'current').is_dir()


def size(path):
    files = [path] if path.is_file() else [p for p in path.rglob('*') if p.is_file() and not p.is_symlink()]
    return sum(p.stat().st_size for p in files)


def installed(mode, folder):
    if mode == 'agent':
        return any((folder / i['interface'] / 'agent.db').is_file() for i in instances(folder))
    try:
        return bool(json.loads((folder / 'settings.json').read_text(encoding='utf-8')).get('interface'))
    except (FileNotFoundError, ValueError):
        return False


def instances(folder):
    try:
        return json.loads((folder / 'manager.json').read_text(encoding='utf-8'))['instances']
    except (FileNotFoundError, ValueError, KeyError):
        return []


def copy_file(source, target):
    if source.suffix != '.db':
        shutil.copy2(source, target)
        return
    # A consistent snapshot, also while the running edition writes.
    with closing(sqlite3.connect(source, timeout=10)) as old, closing(sqlite3.connect(target)) as new:
        old.backup(new)
    os.chmod(target, 0o600)


def copy_tree(source, target):
    target.mkdir(mode=0o700)
    for item in source.iterdir():
        if item.is_symlink() or item.name.endswith(DATABASE_PARTS):
            continue
        try:
            if item.is_dir():
                copy_tree(item, target / item.name)
            elif item.is_file():
                copy_file(item, target / item.name)
        except FileNotFoundError:
            pass  # A temporary file that was just replaced.


def make_copy():
    """Copy the data in use to /state/v2 and return the copied names."""
    names = sorted(p.name for p in ROOT.iterdir() if p.name not in NOT_COPIED and not p.name.startswith('.')
                   and not p.is_symlink() and not p.name.endswith(DATABASE_PARTS))
    needed = sum(size(ROOT / n) for n in names)
    if shutil.disk_usage(ROOT).free < needed * 2 + 20 * 1024 * 1024:
        raise Refused('Ổ đĩa không đủ chỗ trống để sao chép dữ liệu.')
    fresh = ROOT / (FOLDER + '.new')
    if fresh.exists():
        shutil.rmtree(fresh)  # Left by an interrupted copy.
    fresh.mkdir(mode=0o700)
    for name in names:
        if (ROOT / name).is_dir():
            copy_tree(ROOT / name, fresh / name)
        else:
            copy_file(ROOT / name, fresh / name)
    if (ROOT / FOLDER).exists():
        shutil.rmtree(ROOT / FOLDER)
    os.replace(fresh, ROOT / FOLDER)
    return names


def compare(path):
    """Row counts of every table of one database."""
    with closing(sqlite3.connect(path, timeout=10)) as con:
        if con.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
            raise Refused('Database bản sao bị hỏng: ' + path.name)
        names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {n: con.execute('SELECT count(*) FROM "%s"' % n.replace('"', '""')).fetchone()[0] for n in names}


def prepare(form=None):
    with LOCK:
        data = read()
        if not hybrid() or data.get('edition') != 'current':
            raise Refused('Bản mới đang chạy, không cần sao chép nữa.')
        if not installed(data['mode'], ROOT):
            raise Refused('Hãy cài xong bản đang chạy trước khi chuẩn bị chuyển.')
        names = make_copy()
        data.update(copied=names, copied_at=int(time.time()))
        data.pop('test', None)
        data.pop('failed', None)
        write(data)
        return status()


def test(form=None):
    """Run the next edition's own checks on the copy. Nothing changes WireGuard."""
    with LOCK:
        data = read()
        if data.get('edition') != 'current' or not data.get('copied_at') or not (ROOT / FOLDER).is_dir():
            raise Refused('Hãy sao chép dữ liệu trước.')
        steps = []
        for path in sorted((ROOT / FOLDER).rglob('*.db')):
            rows = sum(compare(path).values())
            steps.append({'name': 'Bản sao ' + path.relative_to(ROOT / FOLDER).as_posix(), 'ok': True, 'text': 'Đọc được, %d dòng dữ liệu.' % rows})
        with tempfile.TemporaryDirectory() as runtime:
            env = dict(os.environ, WG_RUNTIME_DIR=runtime, WG_STATE_DIR=str(ROOT / FOLDER), NAS_ROOT=str(ROOT / FOLDER), NAS_STATE_DIR=str(ROOT / FOLDER))
            try:
                output = subprocess.run([sys.executable, '-B', str(APP / 'next' / data['mode'] / 'selftest.py')], env=env,
                                        capture_output=True, encoding='utf-8', errors='replace', timeout=80)
                found = json.loads(output.stdout.splitlines()[-1])
            except subprocess.TimeoutExpired:
                found = [{'name': 'Chạy thử bản mới', 'ok': False, 'text': 'Quá 80 giây chưa xong. Hãy thử lại.'}]
            except (ValueError, IndexError):
                print('Chạy thử bản mới lỗi: ' + (output.stderr.strip().splitlines() or ['không có thông báo'])[-1][:200], flush=True)
                found = [{'name': 'Chạy thử bản mới', 'ok': False, 'text': 'Bản mới không khởi động được. Xem log container.'}]
        steps += found
        data['test'] = {'at': int(time.time()), 'ok': all(s['ok'] for s in steps), 'steps': steps}
        write(data)
        return status()


def test_valid(data):
    test_result = data.get('test') or {}
    return bool(test_result.get('ok')) and 0 <= time.time() - test_result['at'] <= TEST_VALID


def switch(form=None):
    """Takes effect at the restart: launch.py copies the data once more, then starts the next edition."""
    with LOCK:
        data = read()
        if data.get('edition') != 'current' or not test_valid(data):
            raise Refused('Hãy chạy thử đạt trong 30 phút gần đây rồi mới chuyển.')
        data.update(edition='next', folder=FOLDER, copy_again=True, trial=STARTS)
        data.pop('failed', None)
        write(data)
        RESTART.set()
        return {'restart': True}


def go_back(form=None):
    with LOCK:
        data = read()
        if not can_go_back(data):
            raise Refused('Không quay về bản cũ được nữa.')
        to_current(data)
        write(data)
        RESTART.set()
        return {'restart': True}


def to_current(data):
    data.update(edition='current', folder='')
    for name in ('trial', 'copy_again', 'test', 'copied_at'):
        data.pop(name, None)


def can_go_back(data):
    return hybrid() and data.get('edition') == 'next' and bool(data.get('copied')) and not data.get('cleaned')


def leftovers(data):
    """Old data that the next edition no longer reads: only what was copied, and the import folder."""
    if data.get('edition') != 'next' or 'trial' in data or data.get('homes'):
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
        data['cleaned'] = True  # First, so a half-deleted original is never used again.
        write(data)
        for name in names:
            shutil.rmtree(ROOT / name) if (ROOT / name).is_dir() else (ROOT / name).unlink()
        print('Đã dọn dữ liệu bản cũ: ' + ', '.join(names), flush=True)
        return status()


def status():
    data = read()
    if not data:
        return {'enabled': False}
    names = leftovers(data)
    return {'version': version.VERSION, 'enabled': data.get('edition') == 'current' or bool(names) or can_go_back(data) or 'trial' in data,
            'other_mode': '' if hybrid() or 'trial' in data else MODES[data['mode']], 'other_data': MODES[data['mode']] in data.get('homes', {}),
            'edition': data.get('edition'), 'mode': data['mode'], 'installed': installed(data['mode'], ROOT / data.get('folder', '')),
            'copied_at': data.get('copied_at'), 'test': data.get('test'), 'ready': data.get('edition') == 'current' and test_valid(data),
            'trial': 'trial' in data, 'failed': data.get('failed'), 'back': can_go_back(data),
            'leftovers': [{'name': n, 'size': size(ROOT / n)} for n in names]}


MODES = {'controller': 'agent', 'agent': 'controller'}


def change_mode(form=None):
    """Use this machine in the other role. Each role has its own folder, so nothing is lost and it can be undone."""
    with LOCK:
        data = read()
        if hybrid() or not data or 'trial' in data:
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


def confirm():
    with LOCK:
        data = read()
        if data.pop('trial', None) is not None:
            write(data)
            print('Bản mới chạy ổn định, đã xác nhận.', flush=True)


def watch(healthy, stopping):
    """The next edition proves itself by staying healthy for 30 seconds."""
    def run():
        good = 0
        while good < 30 and not stopping.wait(1):
            try:
                good = good + 1 if healthy() else 0
            except Exception:
                good = 0
        if good >= 30:
            confirm()
    try:
        if 'trial' in read():
            threading.Thread(target=run, daemon=True).start()
    except (OSError, ValueError):
        pass


ACTIONS = {'/api/suite/prepare': prepare, '/api/suite/test': test, '/api/suite/switch': switch,
           '/api/suite/back': go_back, '/api/suite/clean': clean, '/api/suite/mode': change_mode}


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
        first = env.pop('WG_SUITE_IMAGE', '') or str(APP / 'launch.py')  # A fetched version goes back through the image.
        os.execve(sys.executable, [sys.executable, '-B', '-u', first], env)
