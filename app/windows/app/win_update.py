"""Install a version that nas_update fetched and verified.

The agent only prepares it. service.py, which stays in memory, stops the agent, exchanges the program
folder, starts the new version and brings the old one back when the new one does not answer.
"""
import io
import json
import os
from pathlib import Path
import re
import shutil
import time
import zipfile

import suite

TOP = 'WG-Agent-Windows/'


def folder(state):
    return Path(state) / 'update'


def ready(state):
    return (folder(state) / 'ready.json').is_file()


def stage(state, version, content):
    place = folder(state) / 'new'
    shutil.rmtree(place, ignore_errors=True)
    place.mkdir(parents=True)
    with zipfile.ZipFile(io.BytesIO(content)) as package:
        for item in package.infolist():
            name = item.filename
            if item.is_dir() or not name.startswith(TOP):
                continue
            parts = name[len(TOP):].split('/')
            if any(p in ('', '.', '..') or re.search(r'[\\:]', p) for p in parts):
                raise ValueError('Gói cập nhật có tên file không hợp lệ.')
            target = place.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(package.read(item))
    found = re.search(r"^VERSION = '(.+)'", (place / 'app' / 'version.py').read_text(encoding='utf-8'), re.M)
    if not found or found[1] != version + '-win' or not (place / 'app' / 'service.py').is_file():
        raise ValueError('Gói cập nhật không đúng phiên bản.')
    for path in (place / 'app').rglob('*.py'):
        compile(path.read_text(encoding='utf-8'), str(path), 'exec')
    note(state, 'ready.json', {'version': version})


def note(state, name, data):
    temporary = folder(state) / '.note'
    temporary.write_text(json.dumps(data), encoding='utf-8')
    suite.put_in_place(temporary, folder(state) / name)


def failure(state, version):
    """Why the last attempt with this version was undone, or ''."""
    try:
        data = json.loads(suite.read_text(folder(state) / 'result.json'))
        return data['text'] if data['version'] == version and not data['ok'] else ''
    except (OSError, ValueError, KeyError, TypeError):
        return ''


def move(old, new):
    """A virus scanner may hold a file for a moment."""
    for attempt in range(20):
        try:
            return os.rename(old, new)
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(0.5)


def exchange(state, program):
    """Put the prepared version in place. Returns its version, or '' when the old one stays."""
    version = json.loads(suite.read_text(folder(state) / 'ready.json'))['version']
    ready_file = folder(state) / 'ready.json'
    for _ in range(20):
        try:
            ready_file.unlink(missing_ok=True)
            break
        except PermissionError:
            time.sleep(0.05)
    app, new, old = program / 'app', program / 'app.new', program / 'app.old'
    try:
        if not app.exists() and old.exists():
            move(old, app)
        for leftover in (new, old):
            if leftover.exists():
                shutil.rmtree(leftover)
        shutil.copytree(folder(state) / 'new' / 'app', new)
        move(app, old)
        try:
            move(new, app)
        except OSError:
            move(old, app)
            raise
    except OSError as exc:
        note(state, 'result.json', {'version': version, 'ok': False, 'text': 'Không thay được chương trình (%s). Bản cũ vẫn chạy.' % type(exc).__name__})
        return ''
    return version


def undo(state, program, version):
    bad = program / 'app.bad'
    shutil.rmtree(bad, ignore_errors=True)
    move(program / 'app', bad)
    move(program / 'app.old', program / 'app')
    note(state, 'result.json', {'version': version, 'ok': False, 'text': 'Bản %s không chạy được trên máy này nên bản cũ đã tự chạy lại. Xem file log.' % version})


def finish(state, program, version):
    note(state, 'result.json', {'version': version, 'ok': True, 'text': ''})
    for name in ('Uninstall.ps1', 'Uninstall.cmd'):
        source = folder(state) / 'new' / name
        if source.is_file():
            shutil.copy2(source, program / name)
    for path in (folder(state) / 'new', program / 'app.old', program / 'app.bad'):
        shutil.rmtree(path, ignore_errors=True)
