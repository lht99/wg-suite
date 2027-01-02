"""Saved settings, accounts and browser sessions."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import tempfile
import threading
import time

from suite import put_in_place, read_text
import totp
from wgenv import STATE

COOKIE = 'wg_controller_session'
SESSION_SECONDS = 12 * 3600
_SESSIONS, _FAILED, _LOCK = {}, {}, threading.Lock()


class Invalid(ValueError):
    """A message for the person at the web page."""


def write(name, data):
    """Replace a private file completely or not at all."""
    write_private(STATE / name, data)


def write_private(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name)  # Created with mode 0600.
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
            f.flush()
            os.fsync(f.fileno())
        put_in_place(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def read(name):
    """The saved object, or None if it was never saved. A damaged file stops the program:
    treating it as missing would let anyone create a new administrator."""
    try:
        text = read_text(STATE / name)
    except FileNotFoundError:
        return None
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError('invalid ' + name)
    return data


def _derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()


def new_login(username, password):
    if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,40}', username):
        raise Invalid('Tên đăng nhập chỉ gồm chữ, số và các dấu _ . @ -')
    if not 10 <= len(password) <= 128:
        raise Invalid('Mật khẩu phải từ 10 đến 128 ký tự.')
    salt = secrets.token_hex(16)
    return {'username': username, 'salt': salt, 'hash': _derive(password, salt)}


class NeedCode(Invalid):
    """The password is right; the code of the phone is missing."""
    more = {'need_code': True}


_USED = {'secret': '', 'step': 0}  # Of the last code of this secret, so that nobody can use it a second time.


def second(secret, given):
    """The code of the authenticator app. Asked under _LOCK, after the password was right."""
    if not str(given or '').strip():
        raise NeedCode('Nhập mã 6 số trong ứng dụng xác thực trên điện thoại.')
    if _FAILED.get('(code)', (0, 0))[0] >= 5:
        raise NeedCode('Sai mã quá nhiều lần. Hãy thử lại sau 5 phút.')
    if _USED['secret'] != secret:  # Another phone: its codes are new, also in the same half minute.
        _USED.update(secret=secret, step=0)
    step = totp.matching(secret, given, _USED['step'])
    if not step:
        _FAILED['(code)'] = (_FAILED.get('(code)', (0, 0))[0] + 1, time.monotonic() + 300)
        raise NeedCode('Mã 6 số không đúng hoặc đã dùng rồi. Đợi mã mới rồi nhập lại.')
    _FAILED.pop('(code)', None)
    _USED['step'] = step


def confirm(secret, given):
    with _LOCK:
        second(secret, given)


def sign_in(auth, username, password, source, named=False, given=None, ask_code=True):
    """Five wrong tries lock that address for a minute. An address that only a header names could be invented,
    so all of those together have a limit as well; a visitor through an SSH tunnel does not share it."""
    now = time.monotonic()
    with _LOCK:  # One at a time: each try costs memory and processor time.
        for key, (_, until) in list(_FAILED.items()):
            if until < now:
                del _FAILED[key]
        limits = {source: 5, **({'(named)': 30} if named else {})}
        if any(_FAILED.get(key, (0, 0))[0] >= limit for key, limit in limits.items()):
            raise Invalid('Sai quá nhiều lần. Hãy thử lại sau một phút.')
        good = len(password) <= 128 and hmac.compare_digest(_derive(password, auth['salt']), auth['hash'])
        if not (hmac.compare_digest(username.encode(), auth['username'].encode()) and good):
            for key in limits:
                _FAILED[key] = (_FAILED.get(key, (0, 0))[0] + 1, now + 60)
            raise Invalid('Tên đăng nhập hoặc mật khẩu không đúng.')
        if ask_code and auth.get('totp'):
            second(auth['totp'], given)
        _FAILED.pop(source, None)


def account():
    """The password hash and server epoch bind every browser session."""
    data = read('settings.json') or {}
    return '%s:%s' % (((data.get('auth') or {}).get('hash', '')), data.get('session_epoch', 0))


def revoke_sessions(cookie=''):
    """Invalidate copied cookies while preserving the request being completed."""
    data = read('settings.json')
    if not isinstance(data, dict):
        return
    write('settings.json', dict(data, session_epoch=int(data.get('session_epoch', 0)) + 1))
    token = _token(cookie)
    if token:
        with _LOCK:
            if token in _SESSIONS:
                end, _ = _SESSIONS[token]
                _SESSIONS[token] = (end, account())


def open_session():
    token, mark = secrets.token_urlsafe(32), account()
    with _LOCK:
        _SESSIONS[token] = time.monotonic() + SESSION_SECONDS, mark
    return token


def _token(cookie):
    for part in cookie.split(';'):
        name, _, value = part.strip().partition('=')
        if name == COOKIE:
            return value
    return ''


def signed_in(cookie):
    now, mark = time.monotonic(), account() if _token(cookie) else ''
    with _LOCK:
        for token, (end, _) in list(_SESSIONS.items()):
            if end < now:
                del _SESSIONS[token]
        return _SESSIONS.get(_token(cookie), (0, None))[1] == mark


def close_all_sessions():
    with _LOCK:
        _SESSIONS.clear()


def close_session(cookie):
    with _LOCK:
        _SESSIONS.pop(_token(cookie), None)


# --- Values typed by the user ---------------------------------------------

def port(value, label, low=1024):
    text = str(value or '').strip()
    if not text.isascii() or not text.isdigit() or not low <= int(text) <= 65535:
        raise Invalid('%s phải là số từ %d đến 65535.' % (label, low))
    return int(text)


def is_ipv4(text):
    try:
        return bool(ipaddress.IPv4Address(text))
    except ValueError:
        return False


def host(value):
    text = str(value or '').strip().lower()
    if not is_domain(text) or text.rpartition('.')[2].isdigit() and not is_ipv4(text):  # 10.0.0.999 is neither.
        raise Invalid('Địa chỉ công khai phải là IP hoặc tên miền, không kèm http:// hay port.')
    return text


def sources(value):
    """IPv4 addresses or networks, separated by commas or spaces."""
    result = []
    for part in re.split(r'[\s,;]+', str(value or '').strip()):
        if part:
            try:
                result.append(str(ipaddress.IPv4Network(part, strict=False)))
            except ValueError:
                raise Invalid('“%s” không phải IP hoặc dải IPv4.' % part[:60]) from None
    if len(result) > 20:
        raise Invalid('Tối đa 20 địa chỉ.')
    return result


def addresses(value):
    """Single IPv4 addresses, separated by commas or spaces."""
    result = sources(value)
    if any(not item.endswith('/32') for item in result):
        raise Invalid('Hãy nhập từng IP gateway, không nhập dải.')
    return [item[:-3] for item in result]


def is_domain(name):
    return bool(re.fullmatch(r'[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?', name))


def web(form):
    names = [n for n in re.split(r'[\s,;]+', str(form.get('web_hosts') or '').strip().lower()) if n]
    if len(names) > 10 or not all(map(is_domain, names)):
        raise Invalid('Tên miền mở web không hợp lệ.')
    return {'public': form.get('web_public') is True, 'allow': sources(form.get('web_allow')), 'hosts': names}
