"""Secrets of this computer, encrypted with DPAPI by the account that runs the agent (SYSTEM).

A copy of the data folder is useless on another computer or for another account. This does not stop an
administrator of this very computer, who can become SYSTEM.

WireGuard reads a tunnel file whose name ends in .conf.dpapi in the same form: encrypted as SYSTEM with
the tunnel name as its description. The rest of the program keeps using the name without .dpapi.
"""
import base64
from contextlib import closing
import ctypes
from ctypes import wintypes
import json
import os
import time
from pathlib import Path
import sqlite3
import tempfile

MARK, HIDDEN = 'dpapi:', 1  # CRYPTPROTECT_UI_FORBIDDEN
FOREIGN = 'Khóa này được mã hóa trên máy khác hoặc bằng tài khoản khác nên không dùng được ở đây. Hãy kết nối lại với Controller.'


def replace_retry(source, target):
    for attempt in range(500):
        try:
            return os.replace(source, target)
        except PermissionError:
            if attempt == 499:
                raise OSError('Không thể thay file vì tiến trình khác vẫn đang khóa file sau 5 giây.')
            time.sleep(0.01)


class Foreign(ValueError):
    pass


class Blob(ctypes.Structure):
    _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_char))]


def _call(name, data, *middle):
    crypt, kernel = ctypes.WinDLL('crypt32', use_last_error=True), ctypes.WinDLL('kernel32')
    kernel.LocalFree.argtypes, kernel.LocalFree.restype = [ctypes.c_void_p], ctypes.c_void_p
    given, got = Blob(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char))), Blob()
    if not getattr(crypt, name)(ctypes.byref(given), *middle, None, None, None, HIDDEN, ctypes.byref(got)):
        raise Foreign(FOREIGN) if name == 'CryptUnprotectData' else OSError(ctypes.get_last_error(), name)
    try:
        return ctypes.string_at(got.data, got.size)
    finally:
        kernel.LocalFree(ctypes.cast(got.data, ctypes.c_void_p))


def encrypt(data, description):
    return _call('CryptProtectData', data, ctypes.c_wchar_p(description))


def decrypt(data):
    return _call('CryptUnprotectData', data, None)


def seal(text):
    return MARK + base64.b64encode(encrypt(text.encode(), 'WG Agent')).decode()


def unseal(text):
    return decrypt(base64.b64decode(text[len(MARK):])).decode() if text.startswith(MARK) else text


def pack(data):
    return {'sealed': seal(json.dumps(data))}


def unpack(data):
    return json.loads(unseal(data['sealed'])) if 'sealed' in data else data


# --- Tunnel files. `path` is always <folder>/<name>.conf.

def sealed(path):
    return path.with_name(path.name + '.dpapi')


def plain_wanted(path):
    """WireGuard on this computer could not start the encrypted file, see win.quick."""
    return path.with_suffix('.plain').exists()


def on_disk(path):
    """The file that WireGuard is told to read."""
    return sealed(path) if sealed(path).exists() else path


def content_of(path):
    """Of a file that another program may hold just now: this one in another process, or a virus scanner."""
    for _ in range(100):
        try:
            return path.read_bytes()
        except PermissionError:
            time.sleep(0.01)
    return path.read_bytes()


def tunnels(folder):
    found = set(folder.glob('*.conf'))
    for path in folder.glob('*.conf.dpapi'):
        try:
            decrypt(content_of(path))
            found.add(path.with_name(path.name[:-len('.dpapi')]))
        except Foreign:
            pass  # protect() has said so.
    return sorted(found)


def read_tunnel(path):
    path = on_disk(path)
    content = content_of(path)
    return (decrypt(content) if path.suffix == '.dpapi' else content).decode().replace('\r\n', '\n')


def write_tunnel(path, content):
    if plain_wanted(path):
        return write_file(path, content.encode())
    write_file(sealed(path), encrypt(content.encode(), path.stem))
    path.unlink(missing_ok=True)


def remove_tunnel(path):
    for item in (path, sealed(path), path.with_suffix('.plain')):
        item.unlink(missing_ok=True)


def to_plain(path):
    content = read_tunnel(path)
    path.with_suffix('.plain').touch()
    write_file(path, content.encode())
    sealed(path).unlink(missing_ok=True)


def write_file(path, content):
    path.parent.mkdir(exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.new')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        replace_retry(name, path)
    except BaseException:
        os.unlink(name)
        raise


# --- Once at every start: what an earlier version left readable.

def protect(root, repoint):
    """Encrypt keys of versions before 87. `repoint(name, old, new)` tells the tunnel service about its new file."""
    root = Path(root)
    for path in sorted((root / 'wireguard').glob('*.conf')):
        if plain_wanted(path):
            continue
        content, target = content_of(path), sealed(path)
        write_file(target, encrypt(content, path.stem))
        if decrypt(content_of(target)) == content and repoint(path.stem, path, target):
            path.unlink()
            print('Đã mã hóa khóa của ' + path.stem, flush=True)
        else:
            target.unlink()
            print('Chưa mã hóa được khóa của %s, giữ file cũ.' % path.stem, flush=True)
    for database in sorted(root.glob('*/agent.db')):
        with closing(sqlite3.connect(database, timeout=5)) as con:
            con.execute('PRAGMA secure_delete=ON')
            try:
                rows = con.execute("SELECT key,value FROM settings WHERE key IN ('config','previous')").fetchall()
            except sqlite3.OperationalError:
                continue
            readable = [(seal(value), key) for key, value in rows if not value.startswith(MARK)]
            if readable:
                with con:
                    con.executemany('UPDATE settings SET value=? WHERE key=?', readable)
                con.execute('VACUUM')  # No copy of the old text stays in unused pages.
                print('Đã mã hóa cài đặt của ' + database.parent.name, flush=True)
            for value in (v for _, v in rows if v.startswith(MARK)):
                try:
                    unseal(value)
                except Foreign as exc:
                    print('[%s] %s' % (database.parent.name, exc), flush=True)
                    break
