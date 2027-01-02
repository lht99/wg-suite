"""Controller side of agent approval.

Commands from an unknown agent: agent_enroll_start, agent_enroll_reveal and
agent_enroll_status. They only create a pending row; nothing else changes until the
administrator approves it after comparing the code. The registration key leaves the
Controller encrypted for that agent only, and only after approval.

A machine without a WireGuard interface sends want_peer and no address. The address is
chosen at approval and travels in the same encrypted answer. With want_client it only uses the VPN:
it gets a key for its own configuration instead of the registration key. With can_restore it may take the place of an
earlier gateway: the administrator chooses a copy of that one, which travels in the encrypted answer.
"""
import base64
import ipaddress
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import closing

import agent_backup
import gateway_keys
import host
import peer_issue
from modules.gateway_db import db_readonly
from modules.agent_registration import _controller_wg_ip
from pairing_crypto import code, commitment, new_key, seal, transcript
from wgenv import DATA, NETWORK as WG_NETWORK

TTL = 3600
MAX_PENDING, MAX_PER_SOURCE = 10, 3
_PRIVATE = {}  # Request id -> ephemeral keys. In memory only; a restart ends open requests.
_LOCK = threading.Lock()


def _db():
    con = sqlite3.connect(os.environ.get('WG_ENROLL_DB') or str(DATA / 'agent-enroll.db'), timeout=5)
    con.row_factory = sqlite3.Row
    con.execute('CREATE TABLE IF NOT EXISTS enroll(id TEXT PRIMARY KEY, wg_ip TEXT, public_key TEXT, source TEXT,'
                ' code TEXT, state TEXT, created INTEGER)')
    con.execute('CREATE TABLE IF NOT EXISTS enroll_tunnel(id TEXT PRIMARY KEY, data TEXT NOT NULL)')
    con.execute('CREATE TABLE IF NOT EXISTS enroll_client(id TEXT PRIMARY KEY)')  # The web page is another process.
    con.execute('CREATE TABLE IF NOT EXISTS enroll_restore(id TEXT PRIMARY KEY)')
    return con


def _hex(value, size=32):
    raw = bytes.fromhex(value) if isinstance(value, str) and len(value) == size * 2 else b''
    if len(raw) != size:
        raise ValueError('invalid enrollment data')
    return raw


def handle(req, source):
    """Entry point for the TCP server."""
    try:
        action = {'agent_enroll_start': _start, 'agent_enroll_reveal': _reveal,
                  'agent_enroll_status': _status}[req.get('cmd')]
        with _LOCK, closing(_db()) as con, con:
            old = int(time.time()) - TTL
            for row in con.execute('SELECT id FROM enroll WHERE created<?', (old,)):
                _PRIVATE.pop(row['id'], None)
            con.execute('DELETE FROM enroll WHERE created<?', (old,))
            con.execute('DELETE FROM enroll_client WHERE id NOT IN (SELECT id FROM enroll)')
            con.execute('DELETE FROM enroll_restore WHERE id NOT IN (SELECT id FROM enroll)')
            con.execute('DELETE FROM enroll_tunnel WHERE id NOT IN (SELECT id FROM enroll)')
            return action(con, req, source)
    except (KeyError, ValueError, TypeError) as exc:
        return {'status': 'error', 'message': str(exc)}


def _start(con, req, source):
    want = req.get('want_peer') is True and req.get('wg_ip') == ''
    client = want and req.get('want_client') is True
    address = '' if want else ipaddress.IPv4Address(req.get('wg_ip'))
    if not want and (address not in WG_NETWORK or address in (WG_NETWORK.network_address, WG_NETWORK.broadcast_address)
                     or str(address) == _controller_wg_ip()):
        raise ValueError('node outside managed WireGuard subnet')
    key = req.get('public_key')
    if not isinstance(key, str) or len(base64.b64decode(key, validate=True)) != 32:
        raise ValueError('invalid node identity')
    _hex(req.get('commit'))
    # Requests that lost their keys in a restart can never finish.
    for row in con.execute("SELECT id FROM enroll WHERE state IN ('new','pending')").fetchall():
        if row['id'] not in _PRIVATE:
            con.execute('DELETE FROM enroll WHERE id=?', (row['id'],))
    open_rows = con.execute("SELECT source FROM enroll WHERE state IN ('new','pending')").fetchall()
    if len(open_rows) >= MAX_PENDING or sum(r['source'] == source for r in open_rows) >= MAX_PER_SOURCE:
        raise ValueError('too many enrollment requests')
    identifier, nonce = secrets.token_urlsafe(24), secrets.token_bytes(32)
    private, public = new_key()
    _PRIVATE[identifier] = {'private': private, 'public': public, 'nonce': nonce, 'commit': req['commit'], 'want': want, 'client': client}
    con.execute('INSERT INTO enroll VALUES(?,?,?,?,?,?,?)',
                (identifier, str(address), key, source, '', 'new', int(time.time())))
    if client:
        con.execute('INSERT INTO enroll_client VALUES(?)', (identifier,))
    if want and req.get('can_restore') is True:
        con.execute('INSERT INTO enroll_restore VALUES(?)', (identifier,))
    return {'status': 'ok', 'id': identifier, 'controller_key': public.hex(), 'nonce': nonce.hex(), 'client': client}


def _find(con, req):
    row = con.execute('SELECT * FROM enroll WHERE id=?', (str(req.get('id')),)).fetchone()
    if row is None or row['id'] not in _PRIVATE:
        raise ValueError('enrollment expired')
    return row, _PRIVATE[row['id']]


def _reveal(con, req, source):
    row, keys = _find(con, req)
    agent, nonce = _hex(req.get('agent_key')), _hex(req.get('nonce'))
    if row['state'] != 'new' or not secrets.compare_digest(commitment(agent, nonce), keys['commit']):
        raise ValueError('enrollment data does not match')
    keys['agent'] = agent
    keys['digest'] = transcript(row['wg_ip'], row['public_key'], agent, nonce, keys['public'], keys['nonce'])
    con.execute("UPDATE enroll SET state='pending',code=? WHERE id=?", (code(keys['digest']), row['id']))
    return {'status': 'ok', 'state': 'pending'}


def _role(ip, key):
    try:
        with closing(db_readonly()) as con:
            row = con.execute('SELECT role FROM gateways WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone()
        return row[0] if row else ''
    except (sqlite3.Error, OSError):
        return ''


def _status(con, req, source):
    row, keys = _find(con, req)
    answer = {'status': 'ok', 'state': row['state']}
    if row['state'] == 'approved':
        secret = os.environ.get('WG_AGENT_REGISTRATION_KEY', '')
        if len(secret) < 32:
            raise ValueError('registration disabled')
        secret = gateway_keys.for_new(row['public_key'])
        if keys['want']:
            tunnel = con.execute('SELECT data FROM enroll_tunnel WHERE id=?', (row['id'],)).fetchone()
            tunnel = json.loads(tunnel['data'])
            copy = tunnel.pop('restore', None)
            secret = json.dumps({'key': gateway_keys.client_key(row['public_key']) if keys['client'] else secret, 'tunnel': tunnel, **({'restore': agent_backup.opened(copy)[1]} if copy else {})})
        # Repeatable until it expires, in case the answer is lost on the way.
        answer['role'] = _role(row['wg_ip'], row['public_key'])
        answer['sealed'] = seal(keys['private'], keys['agent'], keys['digest'], secret.encode())
    return answer


# --- Used by the web page -------------------------------------------------

def pending():
    with closing(_db()) as con:
        clients, able = ({r['id'] for r in con.execute('SELECT id FROM ' + t)} for t in ('enroll_client', 'enroll_restore'))
        return [dict(r, client=r['id'] in clients, can_restore=r['id'] in able) for r in con.execute(
            "SELECT id,wg_ip,public_key,source,code,created FROM enroll WHERE state='pending' AND created>=? ORDER BY created",
            (int(time.time()) - TTL,))]


def assign(identifier, ip, tunnel, key=None):
    """Give the chosen address to a request that came without one, and the key of the machine whose place it takes."""
    with closing(_db()) as con, con:
        if con.execute("UPDATE enroll SET wg_ip=? WHERE id=? AND state='pending' AND wg_ip=''", (ip, identifier)).rowcount != 1:
            raise ValueError('Yêu cầu đã hết hạn hoặc đã được xử lý.')
        if key:
            con.execute('UPDATE enroll SET public_key=? WHERE id=?', (key, identifier))
        con.execute('INSERT OR REPLACE INTO enroll_tunnel VALUES(?,?)', (identifier, json.dumps(tunnel)))


def unassign(identifier, key):
    with closing(_db()) as con, con:
        con.execute("UPDATE enroll SET wg_ip='',public_key=? WHERE id=? AND state='pending'", (key, identifier))
        con.execute('DELETE FROM enroll_tunnel WHERE id=?', (identifier,))


def decide(identifier, approve, gateway_db, grant_all=True, interface='', network=''):
    """Approve or reject. Approval also records the gateway identity, but never
    replaces the key of an address that already belongs to another machine."""
    with closing(_db()) as con, con:
        con.execute('BEGIN IMMEDIATE')
        row = con.execute("SELECT * FROM enroll WHERE id=? AND state='pending' AND created>=?",
                          (identifier, int(time.time()) - TTL)).fetchone()
        if row is None:
            raise ValueError('Yêu cầu đã hết hạn hoặc đã được xử lý.')
        if approve and not con.execute('SELECT 1 FROM enroll_client WHERE id=?', (identifier,)).fetchone():  # A client is no gateway; peer_issue has recorded it.
            try:
                address = ipaddress.ip_address(row['wg_ip'])
            except ValueError:
                raise ValueError('IP gateway không hợp lệ trong yêu cầu chờ duyệt.')
            managed = ipaddress.ip_network(network, strict=True) if network else WG_NETWORK
            if (address not in managed or address in (managed.network_address, managed.broadcast_address)
                    or str(address) == _controller_wg_ip()):
                raise ValueError('IP gateway không thuộc dải VPN hợp lệ hoặc trùng Controller.')
            installed = False
            with closing(sqlite3.connect(gateway_db, timeout=5)) as target, target:
                target.execute('BEGIN IMMEDIATE')
                known = target.execute('SELECT wg_ip,public_key FROM gateways WHERE wg_ip=? OR public_key=?',
                                       (row['wg_ip'], row['public_key'])).fetchall()
                if any(tuple(k) != (row['wg_ip'], row['public_key']) for k in known):
                    raise ValueError('IP hoặc public key này đã thuộc về máy khác. Kiểm tra lại trước khi duyệt.')
                if known:
                    target.execute("UPDATE gateways SET role=CASE role WHEN 'dual' THEN 'dual' ELSE 'gateway' END,updated=? "
                                   'WHERE wg_ip=?', (int(time.time()), row['wg_ip']))
                else:
                    target.execute("INSERT INTO gateways(wg_ip,role,public_key,updated) VALUES(?,'gateway',?,?)",
                                   (row['wg_ip'], row['public_key'], int(time.time())))
                if not grant_all and not (known and target.execute(
                        'SELECT 1 FROM gateway_peers WHERE gateway_ip=? LIMIT 1', (row['wg_ip'],)).fetchone()):
                    # The same record the web page writes when it takes over a gateway: no automatic grants.
                    target.execute('CREATE TABLE IF NOT EXISTS admin_gateway_roles '
                                   '(wg_ip TEXT PRIMARY KEY, public_key TEXT NOT NULL, role TEXT NOT NULL)')
                    target.execute("INSERT OR REPLACE INTO admin_gateway_roles VALUES(?,?,'gateway')",
                                   (row['wg_ip'], row['public_key']))
                # A pre-addressed gateway may have been approved before its peer was
                # present on the Controller interface. Make that peer durable now.
                has_registry = target.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='wg_peer_registry'"
                ).fetchone()
                if interface and not has_registry:
                    raise ValueError('Thiếu bảng đăng ký peer; không thể duyệt gateway an toàn.')
                if has_registry:
                    if not interface:
                        raise ValueError('Thiếu interface Controller; không thể duyệt gateway an toàn.')
                    tables = {r[0] for r in target.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('gateways','wg_peer_registry','issued_peers')")}
                    if tables != {'gateways', 'wg_peer_registry', 'issued_peers'}:
                        raise ValueError('Thiếu bảng nhận diện peer; không thể duyệt gateway an toàn.')
                    for table in ('gateways', 'wg_peer_registry', 'issued_peers'):
                        rows = target.execute('SELECT wg_ip,public_key FROM %s WHERE wg_ip=? OR public_key=?' % table,
                                              (row['wg_ip'], row['public_key'])).fetchall()
                        if any(tuple(item) != (row['wg_ip'], row['public_key']) for item in rows):
                            raise ValueError('IP hoặc public key lệch trong %s; không thể duyệt gateway.' % table)
                    current = peer_issue.live(interface)
                    desired = ipaddress.ip_network(row['wg_ip'] + '/32')
                    owner = next((key for key, nets in current.items()
                                  if any(ipaddress.ip_address(row['wg_ip']) in net for net in nets)), None)
                    if owner and owner != row['public_key']:
                        raise ValueError('IP này đã thuộc về máy khác trên interface Controller.')
                    own_nets = current.get(row['public_key'], [])
                    if any(net != desired for net in own_nets):
                        raise ValueError('Peer hiện có AllowedIPs không đúng /32; không tự thay đổi peer này.')
                    exact = desired in own_nets
                    # Keep the adopted peer durable even when WireGuard already has it.
                    peer_issue.adopt(target, row['wg_ip'], row['public_key'], 'agent')
                    if not exact:
                        host.output('wg', 'set', interface, 'peer', row['public_key'], 'allowed-ips', row['wg_ip'] + '/32')
                        installed = True
                    try:
                        now = int(time.time())
                        target.execute(
                            'INSERT INTO wg_peer_registry(public_key,wg_ip,endpoint,active,last_seen,removed_at) '
                            'VALUES(?,?,NULL,1,?,NULL) ON CONFLICT(public_key) DO UPDATE SET wg_ip=excluded.wg_ip,active=1,last_seen=excluded.last_seen,removed_at=NULL',
                            (row['public_key'], row['wg_ip'], now))
                        if grant_all:
                            assignments = {(gateway, client) for gateway, client in target.execute(
                                'SELECT gateway_ip,client_ip FROM gateway_peers').fetchall()}
                            denials = {(gateway, key) for gateway, key in target.execute(
                                'SELECT gateway_ip,peer_public_key FROM gateway_peer_denials').fetchall()}
                            for client_ip, client_key in target.execute(
                                    'SELECT wg_ip,public_key FROM wg_peer_registry WHERE active=1 AND wg_ip<>?',
                                    (row['wg_ip'],)).fetchall():
                                if (row['wg_ip'], client_key) in denials or (row['wg_ip'], client_ip) in assignments:
                                    continue
                                target.execute(
                                    'INSERT INTO gateway_peers(gateway_ip,client_ip,enabled,updated,allowed_ips,public_key) '
                                    'VALUES(?,?,1,?,?,?)',
                                    (row['wg_ip'], client_ip, now, client_ip + '/32', client_key))
                    except Exception:
                        if installed:
                            try:
                                host.output('wg', 'set', interface, 'peer', row['public_key'], 'remove')
                            except Exception:
                                pass
                        raise
            con.execute('UPDATE enroll SET state=? WHERE id=?', ('approved' if approve else 'rejected', identifier))
            return
        con.execute('UPDATE enroll SET state=? WHERE id=?', ('approved' if approve else 'rejected', identifier))
