"""Short-lived admin checks shared by web and signed sync processes."""
from contextlib import closing
import json
import secrets
import sqlite3
import time

import peer_checks
import route_probe
from settings import Invalid
from modules import route_diagnostics as diag

SCHEMA = """
CREATE TABLE IF NOT EXISTS check_agents (source TEXT PRIMARY KEY, owner TEXT, seen INT);
CREATE TABLE IF NOT EXISTS peer_checks (id TEXT PRIMARY KEY, kind TEXT, source TEXT, owner TEXT,
 target TEXT, created INT, expires INT, state TEXT, result TEXT);
CREATE INDEX IF NOT EXISTS checks_pending ON peer_checks(source,state,expires);
"""


def supports(req):
    return type(req.get('checks_v')) is int and req['checks_v'] == 1


def note(req, source, owner):
    now = int(time.time())
    try:
        with closing(diag.db_readonly()) as con:
            exists = con.execute("SELECT 1 FROM sqlite_master WHERE name='check_agents'").fetchone()
            row = con.execute('SELECT owner,seen FROM check_agents WHERE source=?', (source,)).fetchone() if exists else None
        if not supports(req) and not row:
            return
        if supports(req) and row and row[0] == owner and 0 <= now - row[1] < 25:
            return
        with closing(diag.db()) as con, con:
            if not exists:
                con.executescript(SCHEMA)
            if supports(req):
                con.execute('INSERT OR REPLACE INTO check_agents VALUES(?,?,?)', (source, owner, now))
            else:
                con.execute('DELETE FROM check_agents WHERE source=?', (source,))
    except sqlite3.Error:
        pass


def next_job(source, owner, req, key=None):
    if not supports(req):
        return {}
    now = int(time.time())
    try:
        with closing((diag.db if key else diag.db_readonly)()) as con, con:
            if key:
                con.execute('BEGIN IMMEDIATE')
            row = con.execute("""SELECT id,kind,target,expires FROM peer_checks p
                WHERE source=? AND owner=? AND state='new' AND expires>?
                AND (SELECT count(*) FROM peer_checks q WHERE q.source=p.source AND q.kind=p.kind
                AND q.state='sent' AND q.expires>?) < CASE kind WHEN 'trace' THEN 1 ELSE 12 END
                ORDER BY kind DESC,rowid LIMIT 1""", (source, owner, now, now)).fetchone()
            if not row:
                return {}
            if key is None:
                return True
            con.execute("UPDATE peer_checks SET state='sent' WHERE id=?", (row[0],))
        job = dict(id=row[0], check=row[1], source=source, target=row[2], expires=row[3])
        return {'peer_check': route_probe.offer(key, source, req['nonce'], job)}
    except sqlite3.Error:
        return {}


def record(source, job, result, owner):
    if not isinstance(job, dict) or 'check' not in job:
        return diag.record(source, job, result, owner=owner)
    if (set(job) != {'id', 'check', 'source', 'target', 'expires'} or job['source'] != source
            or job['check'] not in ('device', 'trace') or type(job['expires']) is not int
            or not all(isinstance(job[k], str) for k in ('id', 'target'))
            or not peer_checks.valid(job['check'], result)):
        return False
    with closing(diag.db()) as con, con:
        return con.execute("""UPDATE peer_checks SET state='done',result=? WHERE id=? AND kind=?
            AND source=? AND owner=? AND target=? AND expires=? AND expires>? AND state='sent'""",
            (json.dumps(result), job['id'], job['check'], source, owner, job['target'],
             job['expires'], time.time())).rowcount == 1


def status(con, source, owner, now):
    row = con.execute('SELECT seen FROM check_agents WHERE source=? AND owner=?', (source, owner)).fetchone()
    return 'unsupported' if not row else 'offline' if now - row[0] > 90 else 'ready'


def queue(con, kind, source, owner, target, now):
    ident = secrets.token_hex(16)
    con.execute("INSERT INTO peer_checks VALUES(?,?,?,?,?,?,?,'new',NULL)",
                (ident, kind, source, owner, target, now, now + (40 if kind == 'trace' else 10)))
    return ident


def create(form):
    source = form.get('source')
    allowed = diag.inventory()
    if not isinstance(source, str) or source == 'controller' or source not in allowed:
        raise Invalid('Chọn máy nguồn hợp lệ.')
    try:
        target = peer_checks.destination(form.get('target'), allowed[source])
    except ValueError:
        raise Invalid('Chỉ nhận IP VPN được cấp quyền hoặc IP công khai hợp lệ.') from None
    now, owner = int(time.time()), diag.owner_for(source)
    with closing(diag.db()) as con, con:
        con.executescript(SCHEMA)
        con.execute('BEGIN IMMEDIATE')
        con.execute('DELETE FROM peer_checks WHERE expires<?', (now - 600,))
        state = status(con, source, owner, now)
        if state != 'ready':
            raise Invalid('Chưa hỗ trợ' if state == 'unsupported' else 'Máy nguồn mất kết nối.')
        if con.execute("""SELECT 1 FROM peer_checks WHERE kind='trace' AND source=?
                AND (created>? OR (state!='done' AND expires>?))""", (source, now - 5, now)).fetchone():
            raise Invalid('Đang Trace hoặc vừa đo. Hãy chờ vài giây.')
        return {'id': queue(con, 'trace', source, owner, target, now)}


def view(form):
    ident = form.get('id')
    if not isinstance(ident, str) or len(ident) != 32:
        raise Invalid('Thiếu mã Trace.')
    with closing(diag.db()) as con:
        con.executescript(SCHEMA)
        row = con.execute("SELECT target,state,expires,result FROM peer_checks WHERE id=? AND kind='trace'",
                          (ident,)).fetchone()
    if not row:
        raise Invalid('Không tìm thấy lượt Trace.')
    target, state, expires, result = row
    return {'target': target, 'state': 'expired' if not result and expires <= time.time() else state,
            'result': json.loads(result) if result else None}


def devices(form, presence=None, controller=None):
    now = int(time.time())
    start = form.get('start') in ('yes', 'resume')
    gap = 2 if form.get('start') == 'resume' else 10
    allowed = diag.inventory() if start else {}
    with closing(diag.db()) as con, con:
        con.executescript(SCHEMA)
        if start:
            con.execute('BEGIN IMMEDIATE')
            con.execute('DELETE FROM peer_checks WHERE expires<?', (now - 600,))
            for source, owner in con.execute("SELECT wg_ip,public_key FROM gateways WHERE role IN ('gateway','dual')"):
                if source not in allowed or status(con, source, owner, now) != 'ready':
                    continue
                targets = allowed[source] & allowed['controller'] - set(route_probe.INTERNET)
                if presence is not None:
                    targets = {ip for ip in targets if presence.get(ip, {}).get('gateway_states', {}).get(source) == 'online'}
                recent = {r[0] for r in con.execute("""SELECT target FROM peer_checks WHERE kind='device'
                    AND source=? AND owner=? AND (created>? OR (state!='done' AND expires>?))""",
                    (source, owner, now - gap, now))}
                for target in sorted(targets - recent):
                    queue(con, 'device', source, owner, target, now)
            for source, owner in con.execute("SELECT wg_ip,public_key FROM gateways"):
                if (controller and presence.get(source, {}).get('controller_state') == 'online'
                        and source in allowed and controller in allowed[source]
                        and status(con, source, owner, now) == 'ready'
                        and not con.execute("""SELECT 1 FROM peer_checks WHERE kind='device' AND source=?
                            AND target=? AND owner=? AND created>?""", (source, controller, owner, now-gap)).fetchone()):
                    queue(con, 'device', source, owner, controller, now)
        rows = con.execute("""SELECT p.source,p.target,p.state,p.result,p.expires FROM peer_checks p
            JOIN gateways g ON p.source=g.wg_ip AND p.owner=g.public_key
            WHERE p.kind='device' AND p.created>? ORDER BY p.rowid""", (now - 21,)).fetchall()
        agents = {s: status(con, s, o, now) for s, o in con.execute(
            "SELECT wg_ip,public_key FROM gateways")}
    checks = {}
    for source, target, state, raw, expires in rows:
        checks.setdefault(source, {})[target] = json.loads(raw) if raw else {
            'status': 'offline' if now >= expires else state}
    return {'agents': agents, 'checks': checks,
            'controller': {source: rows[controller] for source, rows in checks.items() if controller in rows}}
