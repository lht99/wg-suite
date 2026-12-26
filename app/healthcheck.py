import json
import os
import sys
from pathlib import Path

from launch import RUNNING

running = json.loads(RUNNING.read_text())
os.execve(sys.executable, [sys.executable, '-B', str(Path(running['program']) / 'healthcheck.py')], {**os.environ, **running['environment']})
