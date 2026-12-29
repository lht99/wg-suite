"""Copies of the settings of every gateway: its WireGuard key, port, rules, and the networks that were set by hand there.

An agent sends one when something changed, and once a day. They are kept encrypted with the key of that gateway, which
comes from the registration key of this Controller. A copy goes back in two ways: its settings to the agent that runs,
or everything to a new machine that asks to join, so that the other devices need no new configuration.
"""
from contextlib import closing
import hashlib
import json
import re
import secrets
import time

import gateway_keys
import pairing_crypto
import peer_issue
from modules.agent_registration import _SESSIONS, session_of, registration_secret
from modules.gateway_db import db, db_readonly
from peer_removal import tables
from settings import Invalid

KEEP, LIMIT, VALID = 5, 16384, 600
COPIES = 'CREATE TABLE IF NOT EXISTS agent_backups (id INTEGER PRIMARY KEY, public_key TEXT NOT NULL, at INTEGER NOT NULL, mark TEXT NOT NULL, nonce TEXT NOT NULL, sealed TEXT NOT NULL)'
ORDERS = 'CREATE TABLE IF NOT EXISTS agent_restores (public_key TEXT PRIMARY KEY, id TEXT NOT NULL, sealed TEXT NOT NULL, at INTEGER NOT NULL, done INTEGER NOT NULL)'
_HEARD = {}


def receive(req):
    """From an agent, signed like all of its questions."""
    if session_of(req, 'backup') is None:
        return {'status': 'error', 'message': 'session expired or invalid'}
    public, nonce, sealed = _SESSIONS[req['session_id']][1], req['nonce'], req.get('sealed')
    if not isinstance(sealed, str) or len(sealed) > 2 * LIMIT + 65:
        return {'status': 'error', 'message': 'invalid backup'}
    try:
        text = pairing_crypto.unwrap(registration_secret(req['session_id']), 'agent-backup:' + nonce, sealed, LIMIT)
        if not isinstance(json.loads(text), dict):
            raise ValueError('backup')
    except ValueError:
        return {'status': 'error', 'message': 'invalid backup'}
    mark, now = hashlib.sha256(gateway_keys.own(public).encode() + text).hexdigest(), int(time.time())
    with closing(db()) as con, con:
        con.execute(COPIES)
        last = con.execute('SELECT id,mark FROM agent_backups WHERE public_key=? ORDER BY id DESC LIMIT 1', (public,)).fetchone()
        if last and last[1] == mark:
            con.execute('UPDATE agent_backups SET at=? WHERE id=?', (now, last[0]))
        else:
            con.execute('INSERT INTO agent_backups(public_key,at,mark,nonce,sealed) VALUES(?,?,?,?,?)', (public, now, mark, nonce, pairing_crypto.wrap(gateway_keys.own(public), 'agent-backup:' + nonce, text)))
            con.execute('DELETE FROM agent_backups WHERE public_key=? AND id NOT IN (SELECT id FROM agent_backups WHERE public_key=? ORDER BY id DESC LIMIT ?)', (public, public, KEEP))
        con.execute('DELETE FROM agent_backups WHERE public_key NOT IN (SELECT public_key FROM gateways)')  # Deleted here for good.
    return {'status': 'ok'}


def opened(number):
    """(public key, content) of one copy."""
    with closing(db_readonly()) as con:
        row = 'agent_backups' in tables(con) and con.execute('SELECT public_key,nonce,sealed FROM agent_backups WHERE id=?', (number,)).fetchone()
    if not row:
        raise Invalid('Bản sao lưu này không còn. Hãy tải lại trang.')
    try:
        return row[0], json.loads(pairing_crypto.unwrap(gateway_keys.own(row[0]), 'agent-backup:' + row[1], row[2], LIMIT))
    except ValueError:
        raise Invalid('Không mở được bản sao lưu này: khóa đăng ký của Controller đã đổi sau khi sao lưu.') from None


def view(data):
    copies, orders = {}, {}
    with closing(db_readonly()) as con:
        if 'agent_backups' in tables(con):
            for number, key, at in con.execute('SELECT id,public_key,at FROM agent_backups ORDER BY id DESC'):
                copies.setdefault(key, []).append({'id': number, 'at': at})
        if 'agent_restores' in tables(con):
            orders = {r[0]: r[1:] for r in con.execute('SELECT public_key,at,done FROM agent_restores')}
    result, now = [], time.time()
    for g in peer_issue.gateways(data):
        at, done = orders.get(g['public_key'], (0, 0))
        state = '' if now - at > 2 * VALID else 'Đã khôi phục' if done else 'Đang gửi…' if now - at <= VALID else 'Agent chưa nhận, yêu cầu đã hết hạn'
        result.append({'wg_ip': g['wg_ip'], 'public_key': g['public_key'], 'label': g['label'], 'connected': bool(g['endpoint']), 'copies': copies.get(g['public_key'], []), 'state': state})
    return result


def send_back(data, number):
    """The settings of a copy to the agent that runs. Its key and port stay as they are."""
    key, content = opened(number)
    gateway = next((g for g in peer_issue.gateways(data) if g['public_key'] == key), None)
    if gateway is None or not gateway['endpoint']:
        raise Invalid('Máy này đang mất kết nối. Nếu đã thay máy, hãy gửi yêu cầu tham gia từ máy mới rồi chọn bản sao lưu lúc duyệt.')
    identifier = secrets.token_hex(8)
    text = json.dumps({k: content.get(k) for k in ('manual_routes', 'log_days', 'keepalive')}).encode()
    with closing(db()) as con, con:
        con.execute(ORDERS)
        con.execute('INSERT OR REPLACE INTO agent_restores VALUES(?,?,?,?,0)', (key, identifier, pairing_crypto.wrap(gateway_keys.own(key), 'agent-restore:' + identifier, text), int(time.time())))
    return gateway


def order(con, key, now=time.time):
    row = 'agent_restores' in tables(con) and con.execute('SELECT id,sealed,at,done FROM agent_restores WHERE public_key=?', (key,)).fetchone()
    return {'restore': {'id': row[0], 'sealed': row[1]}} if row and not row[3] and 0 <= now() - row[2] <= VALID else {}


def heard(key, done):
    if not re.fullmatch('[0-9a-f]{16}', str(done)) or _HEARD.get(key) == done:
        return
    with closing(db()) as con, con:
        if 'agent_restores' in tables(con):
            con.execute("UPDATE agent_restores SET done=1,sealed='' WHERE public_key=? AND id=?", (key, done))
    _HEARD[key] = done


def for_new_machine(data, number):
    """(address, tunnel, public key) for a machine that takes the place of the gateway of this copy."""
    key, _ = opened(number)
    gateway = next((g for g in peer_issue.gateways(data) if g['public_key'] == key), None)
    if gateway is None:
        raise Invalid('Gateway của bản sao lưu này đã bị xóa trên Controller.')
    if gateway['endpoint']:
        raise Invalid('%s vẫn đang kết nối. Tắt máy cũ và đợi 5 phút, nếu không hai máy sẽ giành kết nối của nhau.' % (gateway['label'] or gateway['wg_ip']))
    return gateway['wg_ip'], dict(peer_issue.tunnel_of(data, gateway['wg_ip']), restore=number), key
