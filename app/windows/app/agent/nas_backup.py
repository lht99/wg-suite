"""A copy of the settings of this gateway goes to its Controller, encrypted, when something changed and once a day.

It comes back as an order for this agent (settings only), or with the approval of a new machine that takes the place of
this one (with the WireGuard key).
"""
import hashlib
import ipaddress
import json
import re
import secrets
import time

import keep
import nas_install
import nas_manual
import nas_password
import pairing_crypto
import store
from version import number
import wg_tunnel

SENT, DONE, KEPT = 'backup_sent', 'restored', 'restored.json'
EVERY, DAY, LIMIT = 60, 86400, 16384
_LOOKED = {}


def content(name, keepalive):
    """None for an interface that this program did not make: its key belongs to another program."""
    path = wg_tunnel.saved(store.ROOT).get(name)
    if path is None:
        return None
    private = re.search(r'^PrivateKey = (\S+)$', keep.read_tunnel(path), re.M)
    return {'private': private[1], 'listen_port': wg_tunnel.listen_port(path), 'forward': bool(wg_tunnel.forwarded(path)), 'relay': wg_tunnel.relayed(path) is True,
            'keepalive': keepalive, 'manual_routes': nas_manual.saved(), 'log_days': store.log_days()}


def settings(data):
    """What a copy says about routes, journal and keepalive, or ValueError."""
    routes, days, keepalive = data.get('manual_routes'), data.get('log_days'), data.get('keepalive')
    if not isinstance(routes, list) or len(routes) > nas_manual.MOST or days not in store.LOG_DAYS or type(keepalive) is not int or not 0 <= keepalive <= 65535:
        raise ValueError('settings')
    for r in routes:
        if not isinstance(r, dict) or set(r) != {'network', 'key', 'wg_ip'} or not wg_tunnel.valid_key(r['key']):
            raise ValueError('route')
        ipaddress.IPv4Network(r['network']), ipaddress.IPv4Address(r['wg_ip'])
    return {nas_manual.SETTING: routes, 'log_days': days}, keepalive


def whole(data):
    """A copy for a new machine, or ValueError."""
    if not wg_tunnel.valid_key(data.get('private')) or type(data.get('listen_port')) is not int or not 1024 <= data['listen_port'] <= 65535 or not all(type(data.get(k)) is bool for k in ('forward', 'relay')):
        raise ValueError('interface')
    return dict(data, settings=settings(data)[0], keepalive=settings(data)[1])


def tick(agent, now=time.time):
    """After a synchronization."""
    version, name = agent.CONTROLLER['version'], agent.cfg['interface']
    if number(version) < 114 or not agent.SESSION['id'] or time.monotonic() - _LOOKED.get(name, -EVERY) < EVERY:
        return
    _LOOKED[name] = time.monotonic()
    data = content(name, agent.cfg.get('persistent_keepalive', 25))
    if data is None:
        return
    text, sent = json.dumps(data, sort_keys=True).encode(), store.setting(SENT) or {}
    mark = hashlib.sha256(text).hexdigest()
    if sent.get('mark') == mark and 0 <= now() - sent['at'] < DAY:
        return
    nonce = secrets.token_hex(16)
    answer = agent.request_controller(agent.signed_request({'cmd': 'agent_backup_v1', 'gateway_ip': agent.cfg['wg_ip'], 'session_id': agent.SESSION['id'], 'timestamp': int(now()), 'nonce': nonce,
                                      'sealed': pairing_crypto.wrap(agent.cfg['registration']['key'], 'agent-backup:' + nonce, text)}, agent.SESSION['key']), agent.cfg['controller'], agent.cfg['port'])
    if answer.get('status') == 'ok':
        store.put(SENT, {'mark': mark, 'at': int(now())})


def heard(agent, answer, public):
    """An order to put the settings of a copy back. Carried out once. Returns a line for the log."""
    order = answer.get('restore')
    if not isinstance(order, dict) or not re.fullmatch('[0-9a-f]{16}', str(order.get('id'))) or order['id'] == store.setting(DONE):
        return ''
    data = nas_password.opened(order.get('sealed'), 'agent-restore:' + order['id'], agent.cfg['registration']['key'], public)
    try:
        values, keepalive = settings(data or {})
    except (ValueError, KeyError, TypeError):
        return ''
    for name, value in values.items():
        store.put(name, value)
    store.set_keepalive(store.path(), keepalive)
    agent.cfg['persistent_keepalive'] = keepalive
    store.put(DONE, order['id'])
    return 'THÀNH CÔNG: đã khôi phục cài đặt từ bản sao lưu trên Controller, %d route thủ công' % len(values[nas_manual.SETTING])


def adopt():
    """The rest of a copy, left by the approval, once this interface has a database."""
    path = store.STATE / KEPT
    if path.exists():
        for name, value in nas_install.read_record(path)['settings'].items():
            store.put(name, value)
        path.unlink()
