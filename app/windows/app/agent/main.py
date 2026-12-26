"""Entry point.

The container starts one web page first (nas_manager). The user scans and selects
WireGuard interfaces there; each one then runs as its own process with its own port,
state folder and database. Installations that still mount /app/config.json run the
single agent in /state exactly as earlier versions did.
"""
import os
from pathlib import Path
import sys

import runpy

import store
import win

HERE = Path(__file__).resolve().parent


def target():
    if os.environ.get('NAS_CHILD') == '1':
        return 'runner.py' if store.configured() and not store.setup_flag().exists() else 'nas_setup.py'
    if (HERE / 'config.json').is_file() and store.manager() is None:
        return 'runner.py'
    return 'nas_manager.py'


def restart():
    """Replace this process, so its parent and log stay the same."""
    sys.stdout.flush()
    os._exit(0)  # nas_manager starts it again at once.


if __name__ == '__main__':
    name = target()
    if name == 'runner.py' and os.environ.get('NAS_CHILD') == '1':
        os.environ['NAS_AGENT_MODE'] = store.setting('mode')
    win.install()
    sys.argv = [str(HERE / name)]
    runpy.run_path(sys.argv[0], run_name='__main__')
