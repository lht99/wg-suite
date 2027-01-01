"""The whole suite with a pretended WireGuard. Usage: python -X utf8 tests/system/run.py [nas|windows] [scenario ...]

Six parts, on a NAS and on Windows (Windows only on a Windows computer). `compat` takes the version before from git.
"""
from concurrent.futures import ThreadPoolExecutor
import inspect
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def before(folder):
    """The source of the version before this one."""
    source = (REPO / 'app/common/version.py').read_text(encoding='utf-8')
    version = re.search(r"^VERSION = '(beta)?(\d+)", source, re.M)
    # Betas upgrade from the last stable release, which may be several numbers behind.
    number = int(re.search(r"^BETA_BASE = '(\d+)'", source, re.M)[1]) if version[1] else int(version[2]) - 1
    packed = subprocess.run(['git', '-C', str(REPO), 'archive', 'v%d' % number, 'app', 'windows'], capture_output=True, check=True).stdout
    tarfile.open(fileobj=io.BytesIO(packed)).extractall(folder, filter='data')
    return folder


def one(name, side):
    """In a process of its own. Says whether it passed."""
    start = time.time()
    done = subprocess.run([sys.executable, '-X', 'utf8', '-B', str(Path(__file__).resolve()), '--one', name, side], capture_output=True, encoding='utf-8', errors='replace', timeout=600)
    print('%s %s · %s · %d giây\n%s' % ('ĐẠT ' if done.returncode == 0 else 'LỖI', name, side, time.time() - start, done.stdout + (done.stderr[-3000:] if done.returncode else '')), flush=True)
    if done.returncode and os.environ.get('GITHUB_ACTIONS'):  # Everybody can read this line; the log needs an account.
        print('::error::%s · %s: %s' % (name, side, (done.stdout[-2500:] + done.stderr[-900:]).replace('%', '%25').replace('\r', '').replace('\n', '%0A')), flush=True)
    return done.returncode == 0


def alone(name, side):
    import scenarios
    folder = Path(tempfile.mkdtemp(prefix='wg-suite-%s-%s-' % (name, side)))
    scenario = getattr(scenarios, name)
    try:
        scenario(folder / 'run', side == 'windows', *([before(folder / 'before')] if 'before' in inspect.signature(scenario).parameters else []))
    except BaseException:
        for file in sorted(folder.rglob('*.log')):  # What the machines said last.
            print('---- %s\n%s' % (file.relative_to(folder), '\n'.join(line[:240] for line in file.read_text('utf-8', 'replace').splitlines()[-14:])))
        raise
    bad = [l for f in folder.rglob('*.log') for l in f.read_text('utf-8', 'replace').splitlines() if re.search(r'Traceback|[A-Z]+ ERROR ', l) and 'TCP ERROR' not in l]
    if bad:
        raise SystemExit('Trong log: ' + '\n'.join(bad[:5]))
    shutil.rmtree(folder, ignore_errors=True)


def main():
    if sys.argv[1:2] == ['--one']:
        return alone(*sys.argv[2:4])
    sys.path.insert(0, str(HERE))
    import scenarios
    known, given = [s.__name__ for s in scenarios.ALL], sys.argv[1:]
    sides = [s for s in ('nas', 'windows') if (s in given or not {'nas', 'windows'} & set(given)) and (s == 'nas' or os.name == 'nt')]
    names = [g for g in given if g in known] or known
    if os.name != 'nt':
        names = [n for n in names if n not in ('client', 'home')]  # The program of such a computer needs Windows.
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda job: one(*job), [(n, s) for n in names for s in sides]))
    print('%d/%d đạt' % (sum(results), len(results)))
    return 0 if all(results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
