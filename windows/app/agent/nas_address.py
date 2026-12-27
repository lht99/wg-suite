"""Another VPN address for this machine, chosen on the Controller.

The order arrives in the signed list. The interface gets the new address and the agent signs in from there; that is
when the Controller changes too. When that does not work within two minutes the earlier address comes back. Should the
Controller have changed without this machine hearing of it, the earlier address is not accepted any more, so
the two are tried in turn until one of them works.
"""
import ipaddress
import re
import time

import nas_install
import nas_routes
import store
import wg_tunnel

PATIENCE = 120
WAITING = None  # The order of the last list.


def valid(agent, order):
    if not isinstance(order, dict) or not re.fullmatch('[0-9a-f]{16}', str(order.get('id'))):
        return False
    try:
        ip, network = ipaddress.IPv4Address(order.get('ip')), agent.MANAGED_NETWORK
    except (ValueError, TypeError):
        return False
    return isinstance(order['ip'], str) and ip in network and ip not in (network.network_address, network.broadcast_address)


def own(agent):
    return agent.cfg['interface'] in wg_tunnel.saved(store.ROOT)


def place(agent, ip):
    """Give the interface this address and remember it everywhere. Can be repeated after a crash."""
    wg_tunnel.change_address(store.ROOT, agent.cfg['interface'], ip)
    store.put('identity', dict(store.setting('identity'), wg_ip=ip))
    for name in (nas_install.ACTIVE, nas_install.COMPLETE, 'managed-scope.json'):
        record = nas_install.read_record(store.STATE / name)
        if record:
            nas_install.write_record(store.STATE / name, dict(record, wg_ip=ip))
    store.put('config', dict(store.setting('config'), wg_ip=ip))
    agent.cfg['wg_ip'] = ip
    agent.SESSION.update(id=None, key=None, expires=0)
    agent._LAST_DESIRED = None  # The tunnel may have been started again: compare it afresh.
    nas_routes._SEEN.clear()


def recover(agent):
    """At the start, before the interface is checked: a change may have been cut off half-way."""
    if (store.setting('address') or {}).get('state') == 'trying':
        place(agent, agent.cfg['wg_ip'])


def heard(agent, export):
    """Called with every verified list. Returns a line for the log."""
    global WAITING
    WAITING = export.get('address') if valid(agent, export.get('address')) else None
    record = store.setting('address') or {}
    if record.get('state') != 'trying':
        return ''
    if agent.cfg['wg_ip'] == record['ip']:
        store.put('address', dict(record, state='done'))
        return 'Đã đổi IP của máy này theo Controller: %s → %s' % (record['old'], record['ip'])
    problem = 'Không liên lạc được với Controller qua IP %s nên đã quay về %s' % (record['ip'], record['old'])
    store.put('address', dict(record, state='failed', problem=problem))
    return 'LỖI: ' + problem


def tick(agent, log, now=time.time):
    """Before every round. True when the agent has to sign in again."""
    record, moment = store.setting('address') or {}, now()
    if record.get('state') == 'trying':
        if 0 <= moment - record['since'] <= PATIENCE:
            return False
        ip = record['old'] if agent.cfg['wg_ip'] == record['ip'] else record['ip']
        store.put('address', dict(record, since=moment))
        log('Chưa liên lạc được với Controller, thử lại bằng IP ' + ip)
        place(agent, ip)
        return True
    order = WAITING
    if not order or record.get('id') == order['id']:
        return False
    old = agent.cfg['wg_ip']
    if order['ip'] == old:
        return False
    if not own(agent):
        store.put('address', dict(order, old=old, state='failed', problem='Interface này không do agent tạo. Hãy đổi IP ở nơi đã tạo ra nó.'))
        return False
    store.put('address', dict(order, old=old, state='trying', since=moment))  # First: a crash then leads back.
    log('Controller yêu cầu đổi IP của máy này: %s → %s' % (old, order['ip']))
    try:
        place(agent, order['ip'])
    except (OSError, ValueError) as exc:
        place(agent, old)
        problem = str(exc) if isinstance(exc, wg_tunnel.Failed) else 'Không đặt được IP mới (%s)' % type(exc).__name__
        store.put('address', dict(order, old=old, state='failed', problem=problem))
        log('LỖI: không đổi được IP: ' + problem)
    return True


def report(agent):
    """For the Controller: the last order and what stopped it. None when the address is not set here."""
    if not own(agent):
        return None
    record = store.setting('address') or {}
    finished = record.get('state') in ('done', 'failed')
    return {'order': record['id'] if finished else '', 'problem': str(record['problem'])[:300] if record.get('state') == 'failed' else ''}
