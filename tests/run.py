"""Every test, in parallel. Usage: python tests/run.py"""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
APP = HERE.parent / 'app'


def python(folder, modules, *paths):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONUTF8='1', PYTHONPATH=os.pathsep.join(map(str, paths)))
    done = subprocess.run([sys.executable, '-B', '-m', 'unittest', *modules], cwd=folder, env=env, capture_output=True,
                          encoding='utf-8', errors='replace', timeout=110)
    lines = done.stderr.splitlines()
    print(folder.relative_to(HERE).as_posix(), modules[0], '+%d' % (len(modules) - 1) if modules[1:] else '',
          next((l for l in lines if l.startswith('Ran ')), ''), lines[-1] if lines else '', flush=True)
    if done.returncode:
        print(done.stderr[-3000:], flush=True)
    return done.returncode


def javascript(path):
    done = subprocess.run(['node', '--test', str(path)], capture_output=True, encoding='utf-8', errors='replace')
    print(path.relative_to(HERE).as_posix(), 'OK' if done.returncode == 0 else done.stdout[-2000:], flush=True)
    return done.returncode


def main():
    jobs = [(python, HERE, ['test_launch', 'test_latest', 'test_flow', 'test_reset', 'test_suite', 'test_wg_tunnel', 'test_wg_forward'], APP, APP / 'common')]
    for edition in ('current', 'next'):
        if not (HERE / edition).is_dir():
            continue
        for mode, slow in (('controller', None), ('agent', {'test_setup', 'test_manager', 'test_store', 'test_pair'})):
            folder = HERE / edition / mode
            names = sorted(p.stem for p in folder.glob('test_*.py'))
            alone = [n for n in names if slow is None or n in slow]
            groups = [[n] for n in alone] + ([[n for n in names if n not in alone]] if len(alone) < len(names) else [])
            jobs += [(python, folder, g, APP / edition / mode, APP / 'common', folder) for g in groups]
        if shutil.which('node'):
            jobs.append((javascript, HERE / edition / 'controller' / 'test_rules.js'))
    if shutil.which('node'):
        jobs.append((javascript, HERE / 'traffic_light_check.cjs'))
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda job: job[0](*job[1:]), jobs))
    return 1 if any(results) else 0


if __name__ == '__main__':
    raise SystemExit(main())
