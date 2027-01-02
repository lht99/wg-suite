"""Started by the scheduled task: environment, log file, then the web page and its agents."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import threading
import time
import urllib.request

HERE = Path(__file__).resolve().parent
LIMIT, KEPT = 5 * 1024 * 1024, 3


def replace_log(source, target):
    for attempt in range(500):
        try:
            return os.replace(source, target)
        except PermissionError:
            if attempt == 499:
                raise OSError('Không thể xoay nhật ký vì tiến trình khác vẫn khóa file sau 5 giây.')
            time.sleep(0.01)


class Log:
    """Text output into a file that never grows without end."""
    encoding = 'utf-8'

    def __init__(self, path):
        self.path, self.lock, self.line_start = path, threading.Lock(), True
        path.parent.mkdir(parents=True, exist_ok=True)
        self.file = path.open('a', encoding='utf-8', buffering=1)

    def write(self, text):
        with self.lock:
            if self.file.tell() > LIMIT:
                self.file.close()
                try:
                    for number in range(KEPT - 1, 0, -1):
                        old = self.path.with_suffix('.%d.log' % number)
                        if old.exists():
                            replace_log(old, self.path.with_suffix('.%d.log' % (number + 1)))
                    replace_log(self.path, self.path.with_suffix('.1.log'))
                except OSError:
                    # A scanner may hold the file briefly; keep logging to the old path.
                    self.file = self.path.open('a', encoding='utf-8', buffering=1)
                else:
                    self.file = self.path.open('a', encoding='utf-8', buffering=1)
            self.file.write(text)
        return len(text)

    def flush(self):
        with self.lock:
            self.file.flush()

    def isatty(self):
        return False


def main():
    state = Path(os.environ.get('WG_AGENT_STATE') or Path(os.environ['ProgramData']) / 'WG-Agent')
    os.environ.update(NAS_STATE_DIR=str(state), PYTHONPATH=os.pathsep.join([str(HERE), str(HERE / 'agent')]), PYTHONUTF8='1',
                      PYTHONIOENCODING='utf-8', PYTHONDONTWRITEBYTECODE='1')
    os.environ.setdefault('NAS_WEB_BIND', '127.0.0.1')
    if sys.argv[1:2] == ['--port'] and len(sys.argv) == 3:
        os.environ['NAS_WEB_PORT'] = str(int(sys.argv[2]))
    os.environ.setdefault('NAS_WEB_PORT', '44350')
    sys.path[:0] = [str(HERE), str(HERE / 'agent')]
    if sys.argv[-1] == '--run':
        return run(state)
    sys.stdout = sys.stderr = Log(state / 'logs' / 'agent.log')
    print(time.strftime('--- %Y-%m-%d %H:%M:%S khởi động'), flush=True)
    import win
    if win.one_per_name('wg-agent-' + os.environ['NAS_WEB_PORT']) is None:
        raise SystemExit('Agent đang chạy rồi.')
    win.JOB = win.end_children_with_me()
    supervise(state)


def run(state):
    """The agent itself, under the process that can exchange it."""
    import keep
    import win
    win.JOB = win.end_children_with_me()  # Its own children end with it when it is exchanged.
    win.install()
    try:
        keep.protect(state, win.repoint)
    except Exception as exc:  # The agent works without it, and tries again at the next start.
        print('Không mã hóa được khóa cũ: ' + type(exc).__name__, flush=True)
    try:
        win.open_ports(state)
    except (OSError, ValueError) as exc:
        print('Không kiểm tra được Windows Firewall: ' + type(exc).__name__, flush=True)
    try:  # Test each tunnel's UDP port now and free it if Windows grabbed it, so the tunnel comes up at install.
        win.claim_ports(state)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print('Không kiểm tra được cổng UDP cho WireGuard: ' + type(exc).__name__, flush=True)
    sys.argv = [str(HERE / 'agent' / 'nas_manager.py')]
    runpy.run_path(sys.argv[0], run_name='__main__')


def start():
    process = subprocess.Popen([sys.executable, '-X', 'utf8', '-B', '-u', str(HERE / 'service.py'), '--run'], env=dict(os.environ), stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, encoding='utf-8', errors='replace', creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))

    def copy():
        for line in process.stdout:
            print(line, end='', flush=True)
    threading.Thread(target=copy, daemon=True).start()
    return process


def stop(process):
    process.kill()
    process.wait(20)
    time.sleep(1)  # Its children end with it.


def answers(process, seconds=90, steady=10):
    """The new version opens its page and is still there a little later."""
    url, end, since = 'http://%s:%s/ready' % (os.environ['NAS_WEB_BIND'], os.environ['NAS_WEB_PORT']), time.monotonic() + seconds, None
    while time.monotonic() < end and process.poll() is None:
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=3) as page:
                since = since or time.monotonic() if page.status == 200 else None
        except OSError:
            since = None
        if since and time.monotonic() - since >= steady:
            return True
        time.sleep(1)
    return False


def supervise(state):
    process = start()
    while True:
        while process.poll() is None and not win_update.ready(state):
            time.sleep(2)
        if not win_update.ready(state):
            raise SystemExit(process.returncode or 1)  # The task starts it again.
        print('Đang cài bản mới', flush=True)
        stop(process)
        version = win_update.exchange(state, HERE.parent)
        process = start()
        if not version:
            print('Không thay được chương trình, bản cũ chạy tiếp', flush=True)
        elif answers(process):
            win_update.finish(state, HERE.parent, version)
            print('Đã cập nhật lên bản ' + version, flush=True)
        else:
            stop(process)
            win_update.undo(state, HERE.parent, version)
            process = start()
            print('Bản %s không chạy được, đã quay về bản cũ' % version, flush=True)


if __name__ == '__main__':
    sys.path.insert(0, str(HERE))
    import win_update
    main()
