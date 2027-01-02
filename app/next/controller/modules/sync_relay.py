"""Controller-issued single-hop relay grants and authenticated sync history."""
from contextlib import closing
from functools import lru_cache
import re
import hashlib
import ipaddress
import threading
import time

import gateway_keys
import sync_relay_frame as wire
from modules.gateway_db import db, db_readonly
from wgenv import NETWORK

LOCK = threading.Lock()
NODES = {}
SCHEMA = """
CREATE TABLE IF NOT EXISTS sync_path_events (
 source TEXT, id TEXT, at INTEGER, kind TEXT, path TEXT, node TEXT, reason TEXT, duration INTEGER,
 PRIMARY KEY(source,id));
CREATE TABLE IF NOT EXISTS sync_path_status (
 source TEXT, path TEXT, node TEXT, reason TEXT, ms REAL, last_ok INTEGER, updated INTEGER,
 PRIMARY KEY(source,path));
CREATE TABLE IF NOT EXISTS sync_presence (
 source TEXT PRIMARY KEY, seen INTEGER, path TEXT, node TEXT, down INTEGER);
"""
PATHS = ('vpn-controller', 'vps', 'node-relay')
REASONS = ('ok', 'connect', 'timeout', 'invalid', 'unavailable', 'switch')
SILENCE = 90


def _node(value):
    ip = wire.vpn_address(value)
    return ip if ip and ipaddress.ip_address(ip) in NETWORK else None


def _silence(con, source, seen, path, node):
    """Record a controller-observed silence once, including after a process crash."""
    at = seen + SILENCE
    ident = hashlib.sha256(('%s:%s:lost' % (source, seen)).encode()).hexdigest()[:32]
    con.execute('INSERT OR IGNORE INTO sync_path_events VALUES(?,?,?,?,?,?,?,?)',
                (source, ident, at, 'lost', path, node, 'unavailable', 0))
    con.execute('UPDATE sync_presence SET down=? WHERE source=?', (at, source))


def register(req, answer):
    """Only a node authenticated with its own long-term key can relay."""
    from modules.agent_registration import _SESSIONS, _session_identity_current
    session = _SESSIONS.get(answer.get('session_id'))
    port = req.get('relay_port')
    if not session or answer.get('role') not in ('gateway', 'dual') or req.get('relay_v') != 1:
        return
    if len(session) < 6:
        return
    ip, public, expires, _, credential, _ = session
    if not _session_identity_current(ip, public, session):
        return
    if type(port) is not int or not 0 < port < 65536 or not wire.vpn_address(ip):
        return
    if credential != gateway_keys.own(public):
        return
    with LOCK:
        NODES[ip] = (public, port, expires)
    answer['relay_node'] = 1


def offers(source, label, permissions=None, use_graph=False):
    from modules import route_diagnostics
    now = int(time.time())
    with LOCK:
        nodes = [(ip, data) for ip, data in NODES.items() if data[2] > now]
    if not nodes:
        return []
    # The same permissions used for route diagnostics also restrict relay selection.
    permissions = permissions if permissions is not None else route_diagnostics.inventory()
    allowed = permissions.get(source, set())
    with closing(db_readonly()) as con:
        eligible = set(con.execute("""SELECT g.wg_ip,g.public_key FROM gateways g
            JOIN wg_peer_registry r ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key
            WHERE r.active=1 AND g.role IN ('gateway','dual')"""))
    candidates = {ip: (public, port) for ip, (public, port, expires) in nodes
                  if ip != source and ip in allowed and (ip, public) in eligible and expires > now}
    if use_graph:
        from modules import p2p_topology
        order = p2p_topology.ranked(source, p2p_topology.topology(permissions),
                                    {ip: ms for ip, ms in p2p_topology.direct_nodes().items() if ip in candidates})
    else:
        order = list(candidates)
    return [{'ip': ip, 'port': candidates[ip][1],
             'ticket': wire.ticket(gateway_keys.own(candidates[ip][0]), label, ip, now + 120)}
            for ip in order[:3]]


def _event(e):
    if not isinstance(e, dict):
        return None
    ident, at, kind, path = (e.get(k) for k in ('id', 'at', 'kind', 'path'))
    node, reason, duration = e.get('node'), e.get('reason'), e.get('duration', 0)
    now = int(time.time())
    if (not isinstance(ident, str) or not re.fullmatch('[0-9a-f]{32}', ident)
            or type(at) is not int or not now - 86400 <= at <= now + 60
            or kind not in ('lost', 'restored', 'changed') or path not in PATHS + (None,)
            or reason not in REASONS or type(duration) is not int or not 0 <= duration <= 86400):
        return None
    node = _node(node) if path == 'node-relay' else None
    return (ident, at, kind, path, node, reason, duration)


def receive(source, report):
    """Called only after the enclosing wait request has been authenticated."""
    if not isinstance(report, dict):
        return []
    events = report.get('events')
    paths = report.get('paths')
    events = events[:24] if isinstance(events, list) else []
    paths = paths[:3] if isinstance(paths, list) else []
    accepted = []
    with closing(db()) as con, con:
        con.executescript(SCHEMA)
        now = int(time.time())
        old = con.execute('SELECT seen,path,node,down FROM sync_presence WHERE source=?', (source,)).fetchone()
        if old and now - old[0] > SILENCE and not old[3]:
            _silence(con, source, old[0], old[1], old[2])
            old = (*old[:3], old[0] + SILENCE)
        active = report.get('active')
        path, node = (active if isinstance(active, (list, tuple)) and len(active) == 2 else (None, None))
        path = path if path in PATHS else None
        node = _node(node) if path == 'node-relay' else None
        if old and old[3]:
            ident = hashlib.sha256(('%s:%s:restored' % (source, old[0])).encode()).hexdigest()[:32]
            con.execute('INSERT OR IGNORE INTO sync_path_events VALUES(?,?,?,?,?,?,?,?)',
                        (source, ident, now, 'restored', path, node, 'ok', min(86400, max(0, now - old[3]))))
        con.execute('INSERT OR REPLACE INTO sync_presence VALUES(?,?,?,?,NULL)', (source, now, path, node))
        for item in events:
            event = _event(item)
            if event:
                con.execute('INSERT OR IGNORE INTO sync_path_events VALUES(?,?,?,?,?,?,?,?)', (source, *event))
                accepted.append(event[0])
        for item in paths:
            if not isinstance(item, dict) or item.get('path') not in PATHS or item.get('reason') not in REASONS:
                continue
            path, reason, ms, last = (item.get(k) for k in ('path', 'reason', 'ms', 'last_ok'))
            if ms is not None and (type(ms) not in (int, float) or not 0 <= ms <= 120000):
                continue
            now = int(time.time())
            if type(last) is not int or not 0 <= last <= now + 60:
                continue
            node = _node(item.get('node')) if path == 'node-relay' else None
            con.execute('INSERT OR REPLACE INTO sync_path_status VALUES(?,?,?,?,?,?,?)',
                        (source, path, node, reason, ms, last, now))
        con.execute('DELETE FROM sync_path_events WHERE at < ?', (int(time.time()) - 604800,))
    return accepted


def answer(req, source, label, owner=None):
    if req.get('relay_v') != 1:
        return {}
    import sqlite3
    result = {}
    try:
        result['sync_ack'] = receive(source, req.get('sync_report'))
        if req.get('p2p_v') == 1 and owner:
            from modules import p2p_topology, route_diagnostics
            permissions = route_diagnostics.inventory()
            ack = p2p_topology.receive(source, owner, req.get('p2p_report'), permissions)
            if ack:
                result['p2p_ack'] = ack
            result['sync_routes'] = offers(source, label, permissions, use_graph=True)
        else:
            result['sync_routes'] = offers(source, label)
    except (ValueError, sqlite3.Error, OSError, KeyError, TypeError):
        pass  # Diagnostics must never stop normal sync.
    return result


@lru_cache(maxsize=1)
def display_topology(bucket):
    """Cache the display only; relay grants always use current permissions."""
    from modules import p2p_topology, route_diagnostics
    import sqlite3
    try:
        permissions = route_diagnostics.inventory()
        return p2p_topology.topology(permissions), p2p_topology.nodes(permissions)
    except (ValueError, OSError, KeyError, TypeError, sqlite3.Error):
        return [], []


def history():
    import sqlite3
    try:
        with closing(db()) as con, con:
            con.executescript(SCHEMA)
            for source, seen, path, node in con.execute(
                    'SELECT source,seen,path,node FROM sync_presence WHERE down IS NULL AND seen < ?',
                    (int(time.time()) - SILENCE,)).fetchall():
                _silence(con, source, seen, path, node)
            con.row_factory = __import__('sqlite3').Row
            paths = [dict(r) for r in con.execute('SELECT * FROM sync_path_status')]
            presence = [dict(r) for r in con.execute('SELECT * FROM sync_presence')]
            events = [dict(r) for r in con.execute(
                'SELECT * FROM sync_path_events ORDER BY at DESC LIMIT 300')]
        edges, nodes = display_topology(int(time.time()) // 15)
        return {'paths': paths, 'events': events, 'presence': presence, 'edges': edges, 'nodes': nodes}
    except sqlite3.Error:
        return {'paths': [], 'events': []}
