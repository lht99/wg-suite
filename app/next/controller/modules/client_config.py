"""The configuration of a computer that is only a client and keeps itself up to date.

Such a computer never gets the registration key of the agents. Its own key is made from that key and its
public key, so it can ask for its own configuration and nothing else. The answer says so as well when the
device was locked or deleted, or when the Controller moved to another VPS.
"""
import base64
from contextlib import closing
import hashlib
import hmac
import json
import threading
import time

import agent_password
from gateway_keys import client_key
import mover
from modules import agent_wait, agent_update, route_diagnostics, peer_checks_api
from modules.agent_registration import _claim_nonce, _valid_key, sign_request
from modules.gateway_db import db_readonly
import peer_issue
import settings
from version import VERSION, sync_version


_INTERNET = {}  # public key -> what that computer said about its way to the Internet
_EXIT = {}  # public key -> 'vps' while that computer carries its Internet over the VPS instead of the direct gateway, else ''
_KNOWN = {}  # public key -> (configuration that was told, problem that was told)
_DNS = {}  # public key -> last authenticated DNS state

def dns_reports():
    """Authenticated DNS state for the Controller UI; no query contents are stored."""
    try:
        saved = settings.read('controller-dns-status.json') or {}
        if saved.get('version') == 1 and isinstance(saved.get('reports'), dict):
            return {ip: item for ip, item in saved['reports'].items() if isinstance(item, dict)}
    except (OSError, ValueError, TypeError):
        pass
    return {item['wg_ip']: dict(item) for item in _DNS.values() if item.get('wg_ip')}


def tell(public, answer, req):
    """One line when that computer uses a changed configuration, or cannot."""
    if answer.get('state') != 'ok':
        return
    from modules.applied import note
    config, before = answer['config'], _KNOWN.get(public, (None, ''))
    shape = [config['address'], config['dns'], config.get('dns_fallback', ''), [[p['wg_ip'], p['allowed_ips']] for p in config['peers']]]
    problem = req['problem'][:200] if isinstance(req.get('problem'), str) and req['problem'].isprintable() else ''
    using = req.get('using') == answer['shape']
    if problem and problem != before[1]:
        note(config['address'], config['address'], 'LỖI: máy {peer} chưa dùng được config mới: ' + problem.replace('{', '(').replace('}', ')'))
    elif using and before[0] not in (None, shape):
        note(config['address'], config['address'], 'THÀNH CÔNG: máy {peer} đang dùng config mới: ' + '; '.join('%s: %s' % (p['label'] or p['wg_ip'], ', '.join(p['allowed_ips'])) for p in config['peers']).replace('{', '(').replace('}', ')'))
    internet = req['internet'][:250] if isinstance(req.get('internet'), str) and req['internet'].isprintable() else ''
    if internet != _INTERNET.get(public, ''):
        note(config['address'], config['address'], 'LỖI: máy {peer} không có Internet: ' + internet.replace('{', '(').replace('}', ')') if internet else 'THÀNH CÔNG: máy {peer} đã có Internet qua VPN')
    _INTERNET[public] = internet
    exits = set(config.get('backup_exits', []))
    reported = req.get('exit')
    exit_via = reported if isinstance(reported, str) and reported in exits | {'vps', ''} else ''
    if exit_via != _EXIT.get(public, ''):
        why = (req['exit_why'][:200] if isinstance(req.get('exit_why'), str) and req['exit_why'].isprintable() else '').replace('{', '(').replace('}', ')')
        if exit_via:
            peer = next((p for p in config['peers'] if p['wg_ip'] == exit_via), None)
            name = (peer['label'] or peer['wg_ip']) if peer else 'VPS'
            ms = req.get('exit_ms')
            delay = ' · %s ms' % round(ms, 1) if type(ms) in (int, float) and 0 <= ms <= 60000 else ''
            note(config['address'], config['address'], 'CẢNH BÁO: máy {peer} đưa Internet qua %s%s (%s)' % (name, delay, why))
        else:
            note(config['address'], config['address'], 'THÀNH CÔNG: máy {peer} đã đưa Internet trở lại gateway trực tiếp')
    _EXIT[public] = exit_via
    active, status = req.get('dns_active'), req.get('dns_status')
    if isinstance(active, str) and len(active) <= 64 and isinstance(status, str) and len(status) <= 240 and status.isprintable():
        item = {'wg_ip': config['address'], 'dns_active': active, 'dns_status': status, 'reported_at': int(time.time())}
        old = _DNS.get(public)
        _DNS[public] = item
        if old != item:
            settings.write('controller-dns-status.json', {'version': 1, 'reports': {p['wg_ip']: p for p in _DNS.values()}})
    _KNOWN[public] = shape if using or before[0] is None else before[0], problem


def state(public, discover=False):
    direction = mover.direction()
    if direction['state'] != 'here':
        return {'state': 'moved', 'move': direction['move']}
    with closing(db_readonly()) as con:
        row = next((r for r in peer_issue.rows(con) if r['public_key'] == public), None)
        if row is None:
            return {'state': 'gone'}
        if public in peer_issue.paused(con):
            return {'state': 'paused'}
        password = agent_password.order(con, public)
    data = settings.read('settings.json')
    config = peer_issue.for_machine(data, row['wg_ip'], public, discover=discover)
    return {'state': 'ok', 'host': data['public_host'], 'port': data['port'], 'vps_ip': data['address'], 'config': config, **agent_password.policy(data, public), **password}


def described(public, agent_version=None, discover=False):
    """The answer for this computer, with `version` that changes with it."""
    answer = state(public, discover=discover)
    if answer['state'] == 'ok':
        c = answer['config']
        answer['shape'] = hashlib.sha256(json.dumps([c['address'], c['dns'], [[p['wg_ip'], p['allowed_ips']] for p in c['peers']]], sort_keys=True).encode()).hexdigest()[:32]
    answer['version'] = hashlib.sha256(json.dumps(answer, sort_keys=True).encode()).hexdigest()[:32]
    settings_data = settings.read('settings.json') or {}
    with closing(db_readonly()) as con:
        row = next((r for r in peer_issue.rows(con) if r['public_key'] == public), None)
    beta = bool(row and row['wg_ip'] in settings_data.get('beta_agents', []))
    answer['controller_version'] = sync_version(agent_version, beta=beta)
    answer['update_channel'] = 'beta' if beta else 'stable'
    return answer


def authentic(req, purpose):
    """(public key, its secret) of a correctly signed, fresh request, or None."""
    public = req.get('public_key')
    try:
        if not _valid_key(public):
            raise ValueError('key')
        key = client_key(public)
        stamp, nonce = req.get('timestamp'), req.get('nonce')
        if not isinstance(req.get('signature'), str) or not hmac.compare_digest(req['signature'].encode(), sign_request(req, key).encode()):
            raise ValueError('signature')
        if type(stamp) is not int or abs(time.time() - stamp) > 120 or not isinstance(nonce, str) or len(nonce) != 32:
            raise ValueError('time')
        _claim_nonce(purpose + ':' + public + ':' + nonce, int(time.time()))
    except ValueError:
        return None
    return public, key


REFUSED = {'status': 'error', 'message': 'invalid request'}
HELD = threading.BoundedSemaphore(100)  # So that agents always find a free place.


def client_wait(req, **timing):
    """Answered when the configuration of this computer is another one than it knows, or after a while. Only a hint:
    the computer then asks for its configuration as always."""
    who = authentic(req, 'client-wait')
    if who is None:
        return REFUSED
    if not HELD.acquire(blocking=False):
        return {'status': 'ok', 'version': '', 'busy': True}
    source = route_diagnostics.client_source(who[0], db_readonly) if req.get('diag_v') == 1 else None
    if source:
        peer_checks_api.note(req, source, who[0])
        route_diagnostics.note_capable(source, who[0], db_readonly, ping=req.get('ping_v') == 1)
    elif req.get('diag_v') != 1:
        route_diagnostics.note_unsupported(who[0], db_readonly)
    def current():
        if source and route_diagnostics.pending(source, connect=db_readonly, owner=who[0],
                ping=req.get('ping_v') == 1, live=route_diagnostics.live_request(req)):
            return 'route-pending'
        if source and peer_checks_api.next_job(source, who[0], req):
            return 'route-pending'
        try:
            return (described(who[0], discover=True) if req.get('endpoint_v') == 1 else described(who[0]))['version']
        except ValueError:  # The device is being changed or removed right now: look unchanged and re-check next tick.
            return req.get('version') or ''
    try:
        found = agent_wait.hold(req.get('version'), current, look=5, **timing)
        answer = {'status': 'ok', 'version': (described(who[0], discover=True) if req.get('endpoint_v') == 1 else described(who[0]))['version'] if found == 'route-pending' else found}
        if found == 'route-pending':
            answer.update(route_diagnostics.response(req, source, who[1], who[0]))
            answer.update(peer_checks_api.next_job(source, who[0], req, who[1]))
        if req.get('relay_v') == 1 and source is None:
            source = route_diagnostics.client_source(who[0], db_readonly)
        if req.get('relay_v') == 1 and source:
            from modules import sync_relay
            answer.update(sync_relay.answer(req, source, who[0], who[0]))
        if req.get('sync_v') == 2:
            answer['sync_v'] = 2
        return answer
    finally:
        HELD.release()


def client_config(req):
    who = authentic(req, 'client')
    if who is None:
        return REFUSED
    public, key = who
    try:
        peer_issue.remember_version(public, req.get('agent_version'))
    except Exception as exc:  # The next report says it again.
        print('CLIENT VERSION ERROR', type(exc).__name__, flush=True)
    try:
        agent_password.heard(public, req.get('page'))
    except Exception as exc:  # The next question says it again.
        print('CLIENT PASSWORD ERROR', type(exc).__name__, flush=True)
    try:
        answer, nonce = described(public, req.get('agent_version'), discover=req.get('endpoint_v') == 1), req['nonce']
    except settings.Invalid:
        # A gateway can change while the client asks. Never send a partial configuration.
        return {'status': 'error', 'message': 'Cấu hình đang thay đổi, hãy thử lại.'}
    try:
        tell(public, answer, req)
    except Exception as exc:  # A line in the log must never stop the answer.
        print('CLIENT LOG ERROR', type(exc).__name__, flush=True)
    return {'status': 'ok', 'answer': answer, 'mac': sign_request({'protocol': 'client-config-v1', 'nonce': nonce, 'answer': answer}, key)}


def client_update(req):
    """A Windows client fetches the current Windows package from the Controller, in signed parts, using its own
    client key — the same proof as client_config. The MAC over {protocol, nonce, answer} ties each part to the
    question, so nobody in between can put another program in its place. A NAS or an agent-less device updates
    another way, and is never served here."""
    who = authentic(req, 'client-update')
    if who is None:
        return REFUSED
    public, key = who
    offset = req.get('offset')
    if req.get('package') != 'windows' or type(offset) is not int or offset < 0:
        return REFUSED
    try:
        content, digest = agent_update.package()
    except (OSError, ValueError):
        return {'status': 'error', 'message': 'package unavailable'}
    answer = {'version': VERSION, 'size': len(content), 'sha256': digest, 'offset': offset,
              'data': base64.b64encode(content[offset:offset + agent_update.PART]).decode()}
    return {'status': 'ok', **answer, 'mac': sign_request({'protocol': 'client-update-v1', 'nonce': req['nonce'], 'answer': answer}, key)}
