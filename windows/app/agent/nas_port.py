"""A new UDP port for the interface of this machine, chosen on the Controller.

The order arrives in the signed list and is carried out once, so a port that somebody sets here later stays.
When no list arrives through the new port within two minutes, the earlier port comes back.
"""
import re
import time

import store
import wg_tunnel

PATIENCE = 120
WAITING = None  # The order of the last list.


def valid(order):
    return (isinstance(order, dict) and re.fullmatch('[0-9a-f]{16}', str(order.get('id'))) is not None
            and type(order.get('port')) is int and 1024 <= order['port'] <= 65535)


def path(agent):
    return wg_tunnel.saved(store.ROOT).get(agent.cfg['interface'])


def heard(export):
    """Called with every verified list. Returns a line for the log."""
    global WAITING
    WAITING = export.get('udp') if valid(export.get('udp')) else None
    record = store.setting('udp') or {}
    if record.get('state') != 'trying':
        return ''
    store.put('udp', dict(record, state='done'))
    return 'Đã đổi port UDP theo Controller: %d → %d' % (record['old'], record['port'])


def change(agent, port):
    wg_tunnel.change_port(store.ROOT, agent.cfg['interface'], port)


def tick(agent, log, now=time.time):
    """Before every round."""
    record, moment = store.setting('udp') or {}, now()
    if record.get('state') == 'trying':
        if moment - record['since'] > PATIENCE:
            problem = 'Không liên lạc được với Controller qua port %d nên đã quay về %d' % (record['port'], record['old'])
            try:
                change(agent, record['old'])
            except wg_tunnel.Failed as exc:
                problem = 'Không liên lạc được với Controller qua port %d, và chưa quay về được: %s' % (record['port'], exc)
            store.put('udp', dict(record, state='failed', problem=problem))
            log('LỖI: ' + problem)
        return
    order = WAITING
    if not order or record.get('id') == order['id']:
        return
    file = path(agent)
    if file is None:
        return store.put('udp', dict(order, state='failed', problem='Interface này không do agent tạo. Hãy đổi port ở nơi đã tạo ra nó.'))
    before = wg_tunnel.listen_port(file)
    if before == order['port']:
        return store.put('udp', dict(order, state='done'))
    store.put('udp', dict(order, state='trying', old=before, since=moment))  # First: a crash then leads back.
    log('Controller yêu cầu đổi port UDP: %d → %d' % (before, order['port']))
    try:
        change(agent, order['port'])
    except wg_tunnel.Failed as exc:
        store.put('udp', dict(order, state='failed', problem=str(exc)))
        log('LỖI: không đổi được port UDP: %s' % exc)


def report(agent):
    """For the Controller: the port in use, the last order and what stopped it. None when the port is not set here."""
    file = path(agent)
    if file is None:
        return None
    record = store.setting('udp') or {}
    return {'port': wg_tunnel.listen_port(file), 'order': record.get('id', '') if record.get('state') != 'trying' else '', 'problem': str(record.get('problem', ''))[:300] if record.get('state') == 'failed' else ''}
