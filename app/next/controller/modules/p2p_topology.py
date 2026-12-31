"""Authenticated, mutually observed WireGuard links used to select sync relays."""
from contextlib import closing
import json
import re
import sqlite3
import time

from modules.gateway_db import db, db_readonly

MAX_AGE = 210
SCHEMA = """
CREATE TABLE IF NOT EXISTS p2p_reports (
 source TEXT PRIMARY KEY, owner TEXT NOT NULL, id TEXT NOT NULL, at INTEGER NOT NULL,
 seen INTEGER NOT NULL, rows TEXT NOT NULL);
"""


def owners(con):
    return dict(con.execute('SELECT wg_ip,public_key FROM gateways UNION ALL SELECT wg_ip,public_key FROM issued_peers'))


def receive(source, owner, report, permissions, now=None):
    now = int(time.time()) if now is None else now
    if not isinstance(report, dict) or source not in permissions:
        return None
    ident, at, rows = (report.get(k) for k in ('id', 'at', 'rows'))
    if (not isinstance(ident, str) or not re.fullmatch('[0-9a-f]{32}', ident)
            or type(at) is not int or not now - 120 <= at <= now + 30
            or not isinstance(rows, list) or len(rows) > 64):
        return None
    clean, used = [], set()
    for row in rows:
        if not isinstance(row, dict):
            return None
        ip, stamp, measured, ms, state = (row.get(k) for k in ('ip', 'handshake', 'measured', 'ms', 'state'))
        if (not isinstance(ip, str) or ip == source or ip not in permissions[source] or ip in used
                or type(stamp) is not int or not now - MAX_AGE <= stamp <= now + 30
                or type(measured) is not int or not now - MAX_AGE <= measured <= at + 30
                or state not in ('ok', 'unreachable')
                or (state == 'ok' and (type(ms) not in (int, float) or not 0 <= ms <= 60000))
                or (state == 'unreachable' and ms is not None)):
            return None
        used.add(ip)
        if ip not in permissions:
            continue  # Static peers and the Controller cannot act as relay nodes.
        clean.append(dict(ip=ip, handshake=stamp, measured=measured, ms=ms, state=state))
    with closing(db()) as con, con:
        con.executescript(SCHEMA)
        if owners(con).get(source) != owner:
            return None
        old = con.execute('SELECT owner,id,at FROM p2p_reports WHERE source=?', (source,)).fetchone()
        if old and old[0] == owner:
            if old[1] == ident:
                return ident
            if at <= old[2]:
                return None
        con.execute('INSERT OR REPLACE INTO p2p_reports VALUES(?,?,?,?,?,?)',
                    (source, owner, ident, at, now, json.dumps(clean, separators=(',', ':'))))
    return ident


def links(reports, permissions, current_owners, now):
    """Require fresh reports from both ends and current permission in both directions."""
    observations = {}
    for source, (owner, at, seen, rows) in reports.items():
        if (source not in permissions or current_owners.get(source) != owner
                or not 0 <= now - seen <= MAX_AGE or not -30 <= now - at <= MAX_AGE):
            continue
        for row in rows:
            if (row['state'] == 'ok' and row['ip'] in permissions[source]
                    and 0 <= now - row['handshake'] <= 150 and 0 <= now - row['measured'] <= MAX_AGE):
                observations[source, row['ip']] = row
    edges = []
    for (a, b), row in observations.items():
        other = observations.get((b, a))
        if a < b and other and a in permissions.get(b, set()):
            edges.append({'a': a, 'b': b, 'ms': round((row['ms'] + other['ms']) / 2, 1),
                          'seen': min(row['measured'], other['measured']),
                          'handshake': min(row['handshake'], other['handshake'])})
    return edges


def topology(permissions, now=None):
    now = int(time.time()) if now is None else now
    try:
        with closing(db_readonly()) as con:
            reports = {source: (owner, at, seen, json.loads(rows)) for source, owner, at, seen, rows
                       in con.execute('SELECT source,owner,at,seen,rows FROM p2p_reports')}
            current_owners = owners(con)
        return links(reports, permissions, current_owners, now)
    except (sqlite3.Error, ValueError, TypeError, KeyError):
        return []


def nodes(permissions, now=None):
    now = int(time.time()) if now is None else now
    try:
        with closing(db_readonly()) as con:
            current = owners(con)
            reports = {s: (o, seen) for s, o, seen in con.execute('SELECT source,owner,seen FROM p2p_reports')}
            presence = dict(con.execute('SELECT source,seen FROM sync_presence'))
        result = []
        for source in sorted(s for s in permissions if s != 'controller'):
            report = reports.get(source)
            supported = bool(report and report[0] == current.get(source))
            seen = presence.get(source, 0)
            result.append({'source': source, 'seen': seen, 'supported': supported,
                           'online': bool(seen and 0 <= now - seen <= MAX_AGE)})
        return result
    except sqlite3.Error:
        return []


def ranked(source, edges, direct_nodes):
    """At most two links: source to relay, relay to Controller. Never relay through a relay."""
    result = []
    for edge in edges:
        node = edge['b'] if edge['a'] == source else edge['a'] if edge['b'] == source else None
        if node in direct_nodes and node != source:
            result.append((edge['ms'] + direct_nodes[node], node))
    return [node for _, node in sorted(result)]


def direct_nodes(now=None):
    now = int(time.time()) if now is None else now
    try:
        with closing(db_readonly()) as con:
            return {source: ms for source, ms in con.execute("""SELECT s.source,s.ms FROM sync_path_status s
                JOIN sync_presence p ON p.source=s.source WHERE p.down IS NULL AND p.path IN ('vpn-controller','vps')
                AND p.seen>=? AND s.path=p.path AND s.reason='ok' AND s.last_ok>=? AND s.ms IS NOT NULL""",
                (now - MAX_AGE, now - MAX_AGE)) if 0 <= ms <= 120000}
    except sqlite3.Error:
        return {}
