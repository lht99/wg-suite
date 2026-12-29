"""Follow the Controller to another VPS.

The order arrives in the signed list. The agent changes the tunnel and the sync port, and stays only when
the new VPS says that the Controller moved there. Otherwise it goes back after two minutes and tries
again later, as long as the old VPS still asks for it. When the Controller is silent, the old VPS is asked at its
public address: it answers there also after the move was ended, and learns what stopped this machine.
"""
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import socket
import subprocess
import time

from modules.wg_dump import recent
import store
import wg_tunnel

PATIENCE, PAUSE, SILENCE, ASK_AGAIN = 120, 300, 30, 60
WAITING = None  # The order of the last list.
TIMES = {'heard': None, 'asked': 0}  # The last list, and the last question at the public address.


def valid(order):
    return (isinstance(order, dict) and isinstance(order.get('id'), str) and wg_tunnel.valid_key(order.get('public_key'))
            and re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', str(order.get('host')))
            and all(type(order.get(k)) is int and 1 <= order[k] <= 65535 for k in ('port', 'udp')))


def heard(export):
    """Called with every verified list."""
    global WAITING
    TIMES['heard'] = time.time()
    WAITING = export.get('move') if valid(export.get('move')) else None
    record = store.setting('move') or {}
    if record.get('state') == 'trying' and export.get('moved_here') == record['id']:
        store.put('move', dict(record, state='done'))
        return 'Đã đổi Controller: từ %s sang %s' % (record['old']['endpoint'], record['new']['endpoint'])
    return ''


def inside(agent, address):
    try:
        return ipaddress.ip_address(address) in agent.MANAGED_NETWORK
    except ValueError:
        return False


def signed(body, key):
    return hmac.new(key.encode(), json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode(), hashlib.sha256).hexdigest()


def ask_old(agent, host, port, report=''):
    """The order of the old VPS, asked at its public address. None when it does not answer or did not move."""
    from modules.controller import request_controller
    key = agent.registration_options().get('key')
    if not key:
        return None
    body = {'cmd': 'agent_move_v1', 'wg_ip': agent.cfg['wg_ip'], 'public_key': agent.local_public_key(), 'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), 'report': report}
    # Encrypted like registration (no session with the old VPS yet): sealed with this agent's key, keyed by its public key.
    reply = request_controller(dict(body, signature=signed(body, key)), host, port, 5, secret=key, label=body['public_key'])
    answer = reply.get('answer')
    if not isinstance(answer, dict) or not hmac.compare_digest(str(reply.get('mac')).encode(), signed({'protocol': 'agent-move-v1', 'nonce': body['nonce'], 'answer': answer}, key).encode()):
        return None
    return answer


def closed(host, port):
    """'' when the Controller of the new VPS answers this machine, else why not."""
    try:
        with socket.create_connection((host, port), 5) as link:
            link.sendall(b'{}\n')
            return '' if b'"status"' in link.recv(200) else 'TCP %d của VPS mới do chương trình khác trả lời' % port
    except ConnectionRefusedError:
        return 'TCP %d của VPS mới bị từ chối' % port
    except OSError:
        return 'TCP %d của VPS mới không trả lời, có thể chưa mở port' % port


def consult(agent, record, moment, log):
    """Ask the old VPS from outside, when the Controller is silent or there is something to report."""
    global WAITING
    if TIMES['heard'] is None:
        TIMES['heard'] = moment  # Just started.
    report = record.get('report', '') if record.get('state') == 'failed' else ''
    unsent = bool(report) and record.get('sent') != report
    if record.get('state') in ('trying', 'done', 'back') or moment - TIMES['asked'] < ASK_AGAIN or not unsent and moment - TIMES['heard'] < SILENCE:
        return record
    if record.get('old'):
        host, port = record['old']['endpoint'].rpartition(':')[0], record['old']['port']
    else:
        peers = [p for p in recent(agent.cfg['interface']).values() if inside(agent, p['allowed_ips'].split('/')[0]) and p.get('endpoint')]
        ours = written(agent) or next((p['endpoint'] for p in peers if p['allowed_ips'].split('/')[0] == agent.cfg['controller']), '')
        host, port = ours.rpartition(':')[0] or agent.cfg['controller'], agent.cfg['port']
    TIMES['asked'] = moment
    answer = ask_old(agent, host, port, report)
    if answer is None:
        return record
    if unsent:
        record = dict(record, sent=report)
        store.put('move', record)
    if valid(answer.get('move')):
        if not WAITING:
            log('Controller cũ báo đã chuyển sang %s' % answer['move']['host'])
        WAITING = answer['move']
    return record


def written(agent):
    """The address of the VPS in the file of an interface made here, else ''."""
    path = wg_tunnel.saved(store.ROOT).get(agent.cfg['interface'])
    return wg_tunnel.endpoint(path) if path else ''


def point(agent, key, side):
    """Use one side of the record: the endpoint of the VPS, and where the Controller answers."""
    name = agent.cfg['interface']
    if name in wg_tunnel.saved(store.ROOT):
        wg_tunnel.change_endpoint(store.ROOT, name, side['endpoint'])
    subprocess.run(['wg', 'set', name, 'peer', key, 'endpoint', side['endpoint']], capture_output=True, text=True, timeout=15, check=True)
    changed = {'controller': side['controller'], 'port': side['port']}
    store.put('config', dict(store.setting('config'), **changed))
    agent.cfg.update(changed)
    agent.SESSION.update(id=None, key=None, expires=0)


def tick(agent, log, now=time.time):
    """Before every round. True when the agent has to register again."""
    record, moment = store.setting('move') or {}, now()
    if record.get('state') == 'done' and written(agent) == record['old']['endpoint'] != record['new']['endpoint']:
        point(agent, record['peer'], record['old'])  # Somebody typed the old address again: also its sync port.
        store.put('move', dict(record, state='back', retry=moment + PAUSE))
        log('Đã đổi Controller: quay về %s theo địa chỉ vừa sửa' % record['old']['endpoint'])
        return True
    if record.get('state') == 'trying' and moment - record['since'] > PATIENCE:
        shaken = recent(agent.cfg['interface']).get(record['peer'], {}).get('latest_handshake', 0) >= record['since']
        reason = '; '.join(filter(None, ['bắt tay được qua UDP' if shaken else 'không bắt tay được qua UDP %s của VPS mới' % record['new']['endpoint'].rpartition(':')[2], closed(record['host'], record['new']['port']) if record.get('host') else '']))
        point(agent, record['peer'], record['old'])
        store.put('move', dict(record, state='failed', retry=moment + PAUSE, report=reason))
        TIMES['asked'] = 0
        log('Chưa đổi được Controller: %s. Đã quay về %s, sẽ thử lại sau %d phút.' % (reason, record['old']['endpoint'], PAUSE // 60))
        return True
    if record.get('state') in ('trying', 'done'):
        # A late packet of the old VPS makes WireGuard answer there again. After a restart of the machine
        # an interface that was made elsewhere also starts with its old file.
        peer = recent(agent.cfg['interface']).get(record['peer'], {})
        if peer.get('endpoint') and peer['endpoint'] == record['old'].get('seen', record['old']['endpoint']) != record['new']['endpoint']:
            subprocess.run(['wg', 'set', agent.cfg['interface'], 'peer', record['peer'], 'endpoint', record['new']['endpoint']], capture_output=True, text=True, timeout=15, check=True)
    record = consult(agent, record, moment, log)
    order = WAITING
    if not order or record.get('state') == 'trying' or record.get('id') == order['id'] and (record['state'] == 'done' or moment < record.get('retry', 0)):
        return False
    peer = recent(agent.cfg['interface']).get(order['public_key'])
    if peer is None or not peer.get('endpoint'):
        return False
    where = agent.cfg['controller']
    old = {'endpoint': written(agent) or peer['endpoint'], 'seen': peer['endpoint'], 'controller': where, 'port': agent.cfg['port']}
    new = {'endpoint': '%s:%d' % (order['host'], order['udp']), 'controller': where if inside(agent, where) else order['host'], 'port': order['port']}
    if new['controller'] != where:  # The Controller is called from outside, so its port has to be open. Inside the tunnel only UDP counts.
        reason = closed(order['host'], order['port'])
        if reason:
            store.put('move', {'id': order['id'], 'state': 'failed', 'peer': order['public_key'], 'host': order['host'], 'old': old, 'new': new, 'since': moment, 'retry': moment + ASK_AGAIN, 'report': reason, 'sent': record.get('sent')})
            log('Chưa đổi được Controller: %s. Vẫn ở %s, sẽ thử lại sau 1 phút.' % (reason, old['endpoint']))
            return False
    store.put('move', {'id': order['id'], 'state': 'trying', 'host': order['host'], 'peer': order['public_key'], 'old': old, 'new': new, 'since': moment})  # First: a crash then leads back.
    log('Đang đổi Controller: từ %s sang %s' % (old['endpoint'], new['endpoint']))
    try:
        point(agent, order['public_key'], new)
    except (OSError, ValueError, subprocess.SubprocessError):
        point(agent, order['public_key'], old)
        store.put('move', {'id': order['id'], 'state': 'failed', 'peer': order['public_key'], 'old': old, 'new': new, 'since': moment, 'retry': moment + PAUSE})
        log('Chưa đổi được Controller: không dùng được địa chỉ %s, vẫn ở %s' % (new['endpoint'], old['endpoint']))
    return True


def view():
    record = store.setting('move') or {}
    if record.get('state') == 'trying':
        return 'Controller đang chuyển sang VPS mới (%s). Agent đang đổi địa chỉ.' % record['new']['endpoint']
    if record.get('state') == 'failed' and WAITING:
        return 'Chưa sang được VPS mới (%s)%s. Agent sẽ tự thử lại.' % (record['new']['endpoint'], ': ' + record['report'] if record.get('report') else '')
    return ''
