"""A backup every day in <state>/backups, and only the last ones are kept.

The files are as readable as the database beside them: for the owner of this folder only, and without a
password, so that they still help when settings.json is lost. What is downloaded gets the password that is typed then.
The installation page takes either kind.
"""
from datetime import datetime
import os
import re
import sqlite3
import subprocess

import mover
import old_state
import settings
from settings import Invalid
import version
from wgenv import STATE

FOLDER, COUNTS, USUAL = STATE / 'backups', (3, 7, 14, 30), 7
NAME = r'wg-controller-[0-9]{4}-[0-9]{2}-[0-9]{2}\.tgz'


def chosen(data):
    kept = data.get('daily_backup') if isinstance(data.get('daily_backup'), dict) else {}
    return {'on': kept.get('on') is not False, 'keep': kept['keep'] if kept.get('keep') in COUNTS else USUAL}


def files():
    """Newest first."""
    return sorted((p for p in FOLDER.iterdir() if re.fullmatch(NAME, p.name) and p.is_file()), reverse=True) if FOLDER.is_dir() else []


def view(data):
    return dict(chosen(data), files=[{'name': p.name, 'time': int(p.stat().st_mtime), 'size': p.stat().st_size} for p in files()])


def today():
    return FOLDER / ('wg-controller-%s.tgz' % version.now()[:10])


def make(data):
    """Write the file of today. A second one on the same day replaces it."""
    try:
        content = mover.everything(data, None, {})[0]
    except (OSError, ValueError, subprocess.SubprocessError):  # The interface is down.
        content = old_state.backup(STATE, data, None)[0]
    FOLDER.mkdir(mode=0o700, exist_ok=True)
    path, temporary = today(), FOLDER / '.new'
    temporary.unlink(missing_ok=True)
    with os.fdopen(os.open(temporary, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), 'wb') as file:
        file.write(content)
        file.flush()
        os.fsync(file.fileno())
    settings.put_in_place(temporary, path)
    trim(data)
    return path


def trim(data):
    for old in files()[chosen(data)['keep']:]:
        old.unlink(missing_ok=True)


def due(data):
    return chosen(data)['on'] and not today().exists()


def sealed(name, password):
    """One of the files with a password, to be downloaded."""
    if not re.fullmatch(NAME, str(name)) or FOLDER / name not in files():
        raise Invalid('Bản sao lưu này không còn. Hãy tải lại trang.')
    return old_state.seal((FOLDER / name).read_bytes(), password)


def clear():
    for path in files():
        path.unlink(missing_ok=True)
    try:
        (FOLDER / '.new').unlink(missing_ok=True)
        FOLDER.rmdir()
    except OSError:
        pass
