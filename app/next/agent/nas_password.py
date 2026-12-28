"""A new password for this web page from the Controller: asking for one, and taking it.

Only its hash arrives, encrypted for this machine. The part that talks to the Controller leaves it in a file; the page
itself, which owns manager.json, takes it from there. Whoever asks sees a code that the Controller shows too.
"""
import hashlib
import hmac
import json
import re
import secrets
import time

import nas_install
import pairing_crypto
import store

FILE, OFF, HELP, HOUR = 'password-order.json', 'otp-off.json', 'help.json', 3600


def carried_out():
    """The last order that is in use, for the Controller."""
    return str((store.manager() or {}).get('password_order') or '')[:32]


def report():
    """What the Controller hears about this page."""
    data = store.manager() or {}
    return {'password': str(data.get('password_order') or '')[:32], 'help': asked(), 'otp': bool((data.get('auth') or {}).get('totp')), 'password_at': data.get('password_at') or 0}


def wanted(answer, name):
    """The Controller asks for codes of a phone, or no longer. Kept, so that it also counts while it cannot be reached."""
    flag, on, off = store.otp_flag(name), answer.get('need_otp') is True, answer.get('otp_off')
    if isinstance(off, dict) and re.fullmatch('[0-9a-f]{16}', str(off.get('id'))) and type(off.get('at')) is int and off['id'] not in ((store.manager() or {}).get('otp_off'), (nas_install.read_record(store.ROOT / OFF) or {}).get('id')):
        nas_install.write_record(store.ROOT / OFF, {'version': 1, 'id': off['id'], 'at': off['at']})
    if on == flag.exists():
        return ''
    flag.touch() if on else flag.unlink()
    return 'Controller %s đăng nhập hai lớp cho trang agent' % ('yêu cầu' if on else 'không còn yêu cầu')


def asked():
    """The open request for the Controller, or None."""
    help_ = nas_install.read_record(store.ROOT / HELP)
    return {'id': help_['id'], 'code': help_['code']} if help_ and help_['state'] == 'waiting' and 0 <= time.time() - help_['at'] < HOUR else None


def ask():
    """From the sign-in page, without an account: it only makes the Controller show a line. One request at a time."""
    if not asked():
        nas_install.write_record(store.ROOT / HELP, {'version': 1, 'id': secrets.token_hex(8), 'code': '%08d' % secrets.randbelow(10 ** 8), 'at': int(time.time()), 'state': 'waiting'})
    return asked()


def answered(identifier):
    """What became of a request: waiting, done, refused, or late."""
    help_ = nas_install.read_record(store.ROOT / HELP)
    return 'late' if not help_ or help_['id'] != identifier or help_['state'] == 'waiting' and not asked() else help_['state']


def close(state):
    help_ = nas_install.read_record(store.ROOT / HELP)
    if help_ and help_['state'] == 'waiting':
        nas_install.write_record(store.ROOT / HELP, dict(help_, state=state))


def opened(sealed, label, key, public):
    """What the Controller encrypted for this machine, or None. A gateway that still signs with the shared key can make its
    own one from it."""
    for secret in (key, hmac.new(key.encode(), ('wg-gateway:' + public).encode(), hashlib.sha256).hexdigest()):
        try:
            data = json.loads(pairing_crypto.unwrap(secret, label, sealed, 16384))
            if isinstance(data, dict):
                return data
        except (ValueError, AttributeError):
            pass
    return None


def heard(answer, key, public=''):
    """Called with every verified answer. Returns a line for the log."""
    if asked() and answer.get('help_refused') == asked()['id']:
        close('refused')
        return 'Controller từ chối yêu cầu đặt lại mật khẩu'
    order = answer.get('password')
    if not isinstance(order, dict) or not re.fullmatch('[0-9a-f]{16}', str(order.get('id'))) or not isinstance(order.get('sealed'), str):
        return ''
    path = store.ROOT / FILE
    if order['id'] == carried_out() or (nas_install.read_record(path) or {}).get('id') == order['id'] or store.manager() is None:
        return ''
    made = opened(order['sealed'], 'agent-password:' + order['id'], key, public) or {}
    if not re.fullmatch('[0-9a-f]{32}', str(made.get('salt'))) or not re.fullmatch('[0-9a-f]{128}', str(made.get('hash'))):
        return ''
    nas_install.write_record(path, {'version': 1, 'id': order['id'], 'salt': made['salt'], 'hash': made['hash']})
    return 'Controller đặt lại mật khẩu trang agent'


def without_codes(auth):
    return {k: v for k, v in auth.items() if k not in ('totp', 'totp_since')}


def switch_off(write):
    """Once for each order, and not when the codes were switched on after it, for example before this machine joined."""
    path = store.ROOT / OFF
    if not path.exists():
        return False
    order, data, done = nas_install.read_record(path), store.manager(), False
    if order and data:
        done = 'totp' in data['auth'] and data['auth'].get('totp_since', 0) <= order['at']
        write(dict(data, auth=without_codes(data['auth']) if done else data['auth'], otp_off=order['id']))
    path.unlink()
    return done


def take(write):
    """Asked every second by the page. `write` saves manager.json."""
    path = store.ROOT / FILE
    if not path.exists():
        return False
    order, data = nas_install.read_record(path), store.manager()
    if order and data and order['id'] != data.get('password_order'):
        write(dict(data, auth={'username': data['auth']['username'], 'salt': order['salt'], 'hash': order['hash']}, password_order=order['id'], password_at=int(time.time())))
        close('done')
    path.unlink()
    return True
