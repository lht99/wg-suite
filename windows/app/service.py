"""Started by the scheduled task: environment, log file, then the web page and its agents."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
LIMIT, KEPT = 5 * 1024 * 1024, 3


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
                for number in range(KEPT - 1, 0, -1):
                    old = self.path.with_suffix('.%d.log' % number)
                    if old.exists():
                        os.replace(old, self.path.with_suffix('.%d.log' % (number + 1)))
                os.replace(self.path, self.path.with_suffix('.1.log'))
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
    """The agent itself, under the process that writes the log."""
    import keep
    import win
    win.JOB = win.end_children_with_me()  # Its own children end with it.
    win.install()
    try:
        keep.protect(state, win.repoint)
    except Exception as exc:  # The agent works without it, and tries again at the next start.
        print('Không mã hóa được khóa cũ: ' + type(exc).__name__, flush=True)
    try:
        win.open_ports(state)
    except (OSError, ValueError) as exc:
        print('Không kiểm tra được Windows Firewall: ' + type(exc).__name__, flush=True)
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


def supervise(state):
    for old in (state / 'update', HERE.parent / 'app.old', HERE.parent / 'app.bad'):  # From versions that exchanged themselves.
        shutil.rmtree(old, ignore_errors=True)
    process = start()
    raise SystemExit(process.wait() or 1)  # The task starts it again.


if __name__ == '__main__':
    sys.path.insert(0, str(HERE))
    main()
