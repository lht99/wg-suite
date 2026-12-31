"""Local sync observations. Never retain request bodies or credentials."""
import secrets
import threading
import time

LOCK = threading.Lock()
STATES = {}
SINK = None
PATHS = ('vpn-controller', 'vps', 'node-relay')
REASONS = ('ok', 'connect', 'timeout', 'invalid', 'unavailable', 'switch')
NAMES = {'vpn-controller': 'Trực tiếp tới Controller', 'vps': 'Qua địa chỉ VPS',
         'node-relay': 'Qua node VPN', 'lost': 'Mất kết nối', 'restored': 'Đã nối lại',
         'changed': 'Đổi đường', 'ok': 'Thành công', 'connect': 'Không kết nối được',
         'timeout': 'Hết thời gian', 'invalid': 'Phản hồi không hợp lệ',
         'unavailable': 'Chưa có đường', 'switch': 'Chuyển đường'}


def describe(kind, path, node, reason, duration=0):
    return ('%s · %s%s · %s%s' % (NAMES.get(kind, kind), NAMES.get(path, 'Chưa rõ'),
            (' · ' + node) if node else '', NAMES.get(reason, reason),
            (' · %s giây' % duration) if duration else ''))


def _state(identity):
    return STATES.setdefault(identity, {'paths': {}, 'events': [], 'active': None, 'down': None})


def _event(state, kind, path, node, reason, duration=0):
    state['events'].append({'id': secrets.token_hex(16), 'at': int(time.time()), 'kind': kind,
                            'path': path, 'node': node, 'reason': reason, 'duration': duration})
    del state['events'][:-100]
    if SINK:
        try:
            SINK(kind, path, node, reason, duration)
        except (OSError, ValueError, __import__('sqlite3').Error):
            pass


def attempt(identity, path, node, reason, ms=None):
    if not identity:
        return
    with LOCK:
        state = _state(identity)
        old = state['paths'].get(path, {})
        state['paths'][path] = {'path': path, 'node': node, 'reason': reason, 'ms': ms,
                                'last_ok': int(time.time()) if reason == 'ok' else old.get('last_ok', 0)}


def finish(identity, path=None, node=None, reason='connect'):
    if not identity:
        return
    with LOCK:
        state = _state(identity)
        now = int(time.time())
        active = state['active']
        if path is None:
            if state['down'] is None:
                state['down'] = now
                _event(state, 'lost', active[0] if active else None, active[1] if active else None, reason)
            return
        current = (path, node)
        if state['down'] is not None:
            _event(state, 'restored', path, node, 'ok', max(0, now - state['down']))
            state['down'] = None
        elif active and current != active:
            _event(state, 'changed', path, node, 'switch')
        state['active'] = current


def snapshot(identity):
    with LOCK:
        state = _state(identity)
        return {'paths': list(state['paths'].values()), 'events': list(state['events']),
                'active': state['active'], 'down': state['down']}


def report(identity):
    data = snapshot(identity)
    return {'paths': data['paths'], 'active': data['active'],
            'events': [e for e in data['events'] if not e.get('sent')][:24]}


def acknowledge(identity, ids):
    if not isinstance(ids, list):
        return
    with LOCK:
        state = _state(identity)
        # Keep local history even after delivery.
        state['events'] = [dict(e, sent=True) if e['id'] in ids else e for e in state['events']]
