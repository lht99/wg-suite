"""Route rounds shared by the web process and encrypted sync server."""
from contextlib import closing
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
import secrets
import sqlite3
import threading
import time

from modules.gateway_db import db, db_readonly
import route_probe

MAX_CELLS = 512
PARALLEL = 8
SOURCE_PARALLEL = 4
SEEN_INTERVAL = 30
LEASE = 120
GAP = 2
SCHEMA = '''
CREATE TABLE IF NOT EXISTS route_rounds (id TEXT PRIMARY KEY, created INTEGER, expires INTEGER);
CREATE TABLE IF NOT EXISTS route_capabilities (source TEXT PRIMARY KEY, owner TEXT);
CREATE TABLE IF NOT EXISTS route_ping_capabilities (source TEXT PRIMARY KEY, owner TEXT, seen INTEGER);
CREATE TABLE IF NOT EXISTS route_round_modes (round_id TEXT PRIMARY KEY, mode TEXT);
CREATE TABLE IF NOT EXISTS route_snapshots (round_id TEXT PRIMARY KEY, body TEXT);
CREATE TABLE IF NOT EXISTS route_jobs (
 id TEXT PRIMARY KEY, round_id TEXT, source TEXT, target TEXT, expires INTEGER, owner TEXT,
 state TEXT, dispatched INTEGER DEFAULT 0, result TEXT);
CREATE INDEX IF NOT EXISTS route_jobs_source ON route_jobs(source,state,expires);
'''


def inventory():
    """Build permissions from the same exports used to configure each machine."""
    import peer_issue
    import settings
    from modules.gateway_manager import export_gateway
    from modules.agent_registration import _controller_wg_ip
    controller = route_probe.address(_controller_wg_ip())
    with closing(db_readonly()) as con:
        gateways = con.execute("""SELECT g.wg_ip,g.role,g.public_key FROM gateways g
            JOIN wg_peer_registry r ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key
            WHERE r.active=1""").fetchall()
        caps = dict(con.execute('SELECT source,owner FROM route_capabilities')) if con.execute(
            "SELECT 1 FROM sqlite_master WHERE name='route_capabilities'").fetchone() else {}
        issued = peer_issue.rows(con)
        paused = peer_issue.paused(con)
        clients = peer_issue.client_versions(con)
    permissions = {'controller': set()}
    targets = {controller}
    for row in issued:
        if row['public_key'] not in paused:
            targets.add(route_probe.address(row['wg_ip']))
    for ip, role, public in gateways:
        if public in paused:
            continue
        targets.add(route_probe.address(ip))
        if role not in ('gateway', 'dual') and caps.get(ip) != public:
            continue
        peers = export_gateway(ip)['peers']
        permissions[ip] = {controller, *(route_probe.address(p['wg_ip']) for p in peers)}
    data = settings.read('settings.json')
    for row in issued:
        if row['kind'] != 'client' or row['public_key'] not in clients or row['public_key'] in paused:
            continue
        config = peer_issue.for_machine(data, row['wg_ip'], row['public_key'])
        permissions[row['wg_ip']] = {controller, *(route_probe.address(p['wg_ip']) for p in config['peers'])}
    permissions['controller'] = targets
    for source, allowed in permissions.items():
        allowed.discard(controller if source == 'controller' else source)
        allowed.update(('1.1.1.1', '8.8.8.8'))
    return permissions


def note_capable(source, owner, connect=None, ping=False):
    """Remember authenticated support without writing on every long poll."""
    try:
        _note_capable(source, owner, connect)
        if ping:
            now = int(time.time())
            with closing((connect or db_readonly)()) as con:
                exists = con.execute("SELECT 1 FROM sqlite_master WHERE name='route_ping_capabilities'").fetchone()
                row = con.execute('SELECT owner,seen FROM route_ping_capabilities WHERE source=?',
                                  (source,)).fetchone() if exists else None
                if row and row[0] == owner and 0 <= now - row[1] < SEEN_INTERVAL:
                    return
            with closing(db()) as con, con:
                if not exists:
                    con.executescript(SCHEMA)
                con.execute('INSERT OR REPLACE INTO route_ping_capabilities VALUES(?,?,?)',
                            (source, owner, now))
        else:
            _forget_ping(owner, connect)
    except sqlite3.Error:
        pass  # A diagnostic must never interrupt ordinary synchronization.


def _forget_ping(owner, connect=None):
    with closing((connect or db_readonly)()) as con:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_ping_capabilities'").fetchone():
            return
        if not con.execute('SELECT 1 FROM route_ping_capabilities WHERE owner=?', (owner,)).fetchone():
            return
    with closing(db()) as con, con:
        con.execute('DELETE FROM route_ping_capabilities WHERE owner=?', (owner,))


def _note_capable(source, owner, connect):
    with closing((connect or db_readonly)()) as con:
        exists = con.execute("SELECT 1 FROM sqlite_master WHERE name='route_capabilities'").fetchone()
        if exists and con.execute('SELECT 1 FROM route_capabilities WHERE source=? AND owner=?',
                                  (source, owner)).fetchone():
            return
    with closing(db()) as con, con:
        con.executescript(SCHEMA)
        con.execute('INSERT OR REPLACE INTO route_capabilities VALUES(?,?)', (source, owner))


def note_unsupported(owner, connect=None):
    """A downgraded agent no longer receives work from earlier rounds."""
    try:
        _forget_ping(owner, connect)
        with closing((connect or db_readonly)()) as con:
            if not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_capabilities'").fetchone():
                return
            if not con.execute('SELECT 1 FROM route_capabilities WHERE owner=?', (owner,)).fetchone():
                return
        with closing(db()) as con, con:
            con.execute('DELETE FROM route_capabilities WHERE owner=?', (owner,))
            con.execute("UPDATE route_jobs SET state='unsupported' WHERE owner=? AND state IN ('queued','leased')", (owner,))
    except sqlite3.Error:
        pass


def owner_for(source):
    if source == 'controller':
        return 'controller'
    import peer_issue
    with closing(db_readonly()) as con:
        row = con.execute('SELECT public_key FROM gateways WHERE wg_ip=?', (source,)).fetchone()
        if row:
            return row[0]
        return next((r['public_key'] for r in peer_issue.rows(con) if r['wg_ip'] == source), None)


def create_round(selections=None, *, permissions=None, now=None, local=True, fallback_source=None, ping_only=False):
    """Snapshot allowed pairs. Selections may narrow the snapshot."""
    now = int(time.time() if now is None else now)
    permissions = inventory() if permissions is None else permissions
    pairs = {(s, t) for s, targets in permissions.items() for t in targets}
    if selections is not None:
        selected = set(selections)
        if not selected <= pairs:
            raise ValueError('Đích không được cấp quyền.')
        pairs = selected
    if not pairs or len(pairs) > MAX_CELLS:
        raise ValueError('Số phép đo vượt giới hạn hoặc không có đích.')
    for source, target in pairs:
        if source != 'controller':
            route_probe.address(source)
        route_probe.address(target)
    owners = {s: owner_for(s) for s, _ in pairs}
    if not all(owners.values()):
        raise ValueError('Không tìm thấy máy được cấp quyền.')
    rid, expiry = secrets.token_hex(16), now + 900
    with closing(db()) as con, con:
        con.executescript(SCHEMA)
        caps = dict(con.execute('SELECT source,owner FROM route_capabilities'))
        if ping_only:
            caps = dict(con.execute('SELECT source,owner FROM route_ping_capabilities'))
        supported = {s for s, owner in owners.items() if s == 'controller' or caps.get(s) == owner}
        snapshot = [{'source': s, 'target': t, 'supported': s in supported} for s, t in sorted(pairs)]
        con.execute('DELETE FROM route_snapshots WHERE round_id IN (SELECT id FROM route_rounds WHERE expires < ?)', (now - 86400,))
        con.execute('DELETE FROM route_jobs WHERE expires < ?', (now - 86400,))
        con.execute('DELETE FROM route_rounds WHERE expires < ?', (now - 86400,))
        con.execute('DELETE FROM route_round_modes WHERE round_id NOT IN (SELECT id FROM route_rounds)')
        con.execute('INSERT INTO route_rounds VALUES(?,?,?)', (rid, now, expiry))
        if ping_only:
            con.execute('INSERT INTO route_round_modes VALUES(?,?)', (rid, 'ping'))
            con.execute("UPDATE route_jobs SET state='skipped' WHERE round_id<>? AND state IN ('queued','leased','conditional')", (rid,))
        con.execute('INSERT INTO route_snapshots VALUES(?,?)', (rid, json.dumps(snapshot)))
        con.executemany('INSERT INTO route_jobs(id,round_id,source,target,expires,state,owner) VALUES(?,?,?,?,?,?,?)',
                        [(secrets.token_hex(16), rid, s, t, expiry, 'queued', owners[s])
                         for s, t in sorted(pairs) if s in supported])
        if fallback_source and fallback_source != 'controller' and fallback_source in supported:
            con.execute("""UPDATE route_jobs SET state='conditional' WHERE round_id=? AND source='controller'
                AND target IN (SELECT target FROM route_jobs WHERE round_id=? AND source=?)""",
                        (rid, rid, fallback_source))
    if local and any(s == 'controller' for s, _ in pairs):
        threading.Thread(target=run_local, daemon=True).start()
    return rid


def matrix(now=None):
    """Latest round and the last completed measurement for each permitted pair."""
    now = int(time.time() if now is None else now)
    with closing(db_readonly()) as con:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_snapshots'").fetchone():
            return {'round': None, 'cells': []}
        row = con.execute('''SELECT r.id,r.created,r.expires,s.body FROM route_rounds r
            JOIN route_snapshots s ON s.round_id=r.id ORDER BY r.created DESC,r.rowid DESC LIMIT 1''').fetchone()
        if not row:
            return {'round': None, 'cells': []}
        rid, created, expires, body = row
        before = con.execute('''SELECT r.id,r.created FROM route_rounds r JOIN route_snapshots s ON s.round_id=r.id
            WHERE r.id<>? ORDER BY r.created DESC,r.rowid DESC LIMIT 1''', (rid,)).fetchone()
        previous = {}
        if before:
            previous = {(s, t): json.loads(result) for s, t, result in con.execute(
                "SELECT source,target,result FROM route_jobs WHERE round_id=? AND state='done'", (before[0],))}
        jobs = {(s, t): (state, at) for s, t, state, at in con.execute(
            'SELECT source,target,state,dispatched FROM route_jobs WHERE round_id=?', (rid,))}
        ping_round = _mode(con, rid) == 'ping'
        seen = dict(con.execute('SELECT source,seen FROM route_ping_capabilities')) if ping_round else {}
        latest, current = {}, {}
        for s, t, result, at, round_id in con.execute('''SELECT source,target,result,dispatched,round_id FROM route_jobs
                WHERE state='done' ORDER BY dispatched DESC,rowid DESC'''):
            if (s, t) not in latest or round_id == rid:
                item = {'result': json.loads(result), 'at': at, 'round': round_id}
                latest.setdefault((s, t), item)
                if round_id == rid:
                    current[s, t] = item
        cells = json.loads(body)
        for cell in cells:
            pair = cell['source'], cell['target']
            state = jobs.get(pair, ('queued', 0))[0]
            cell['state'] = ('unsupported' if not cell['supported'] or state == 'unsupported' else 'skipped' if state == 'skipped'
                             else 'expired' if state != 'done' and now >= expires
                             else 'offline' if ping_round and state != 'done' and pair[0] != 'controller' and seen.get(pair[0], 0) < now - 90
                             else 'running' if state == 'leased' and now - jobs[pair][1] < LEASE
                             else 'pending' if state != 'done' else 'done')
            cell['started'] = jobs.get(pair, ('', 0))[1]
            cell['last'] = current.get(pair) or latest.get(pair)
            cell['previous'] = previous.get(pair) if cell['state'] == 'done' else None
        return {'round': {'id': rid, 'created': created, 'expires': expires},
                'previous_round': {'id': before[0], 'created': before[1]} if before else None, 'cells': cells}


def _mode(con, rid):
    if con.execute("SELECT 1 FROM sqlite_master WHERE name='route_round_modes'").fetchone():
        row = con.execute('SELECT mode FROM route_round_modes WHERE round_id=?', (rid,)).fetchone()
        return row[0] if row else None
    return None


def eligible(con, source, now, owner, ping=False):
    if not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_jobs'").fetchone():
        return None
    if con.execute("SELECT count(*) FROM route_jobs WHERE state='leased' AND dispatched > ?", (now - LEASE,)).fetchone()[0] >= PARALLEL:
        return None
    legacy = '' if ping or not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_round_modes'").fetchone() else (
        ' AND round_id NOT IN (SELECT round_id FROM route_round_modes)')
    row = con.execute("""SELECT id,round_id,source,target,expires FROM route_jobs
        WHERE source=? AND owner=? AND expires>? AND (state='queued' OR (state='leased' AND dispatched<=?))
        """ + legacy + ' ORDER BY rowid LIMIT 1', (source, owner, now, now - LEASE)).fetchone()
    if not row:
        return None
    parallel = SOURCE_PARALLEL if _mode(con, row[1]) == 'ping' else 1
    leased = con.execute("SELECT count(*) FROM route_jobs WHERE source=? AND state='leased' AND dispatched>?",
                         (source, now - LEASE)).fetchone()[0]
    recent = con.execute('SELECT count(*) FROM route_jobs WHERE source=? AND dispatched>?',
                         (source, now - GAP)).fetchone()[0]
    return row if leased < parallel and recent < parallel else None


def pending(source, now=None, connect=None, owner=None, ping=False):
    try:
        with closing((connect or db_readonly)()) as con:
            return bool(eligible(con, source, int(time.time() if now is None else now), owner or owner_for(source), ping))
    except sqlite3.Error:
        return False


def take(source, now=None, owner=None, ping=False):
    now = int(time.time() if now is None else now)
    with closing(db()) as con, con:
        con.execute('BEGIN IMMEDIATE')
        row = eligible(con, source, now, owner or owner_for(source), ping)
        if not row:
            return None
        con.execute("UPDATE route_jobs SET state='leased',dispatched=? WHERE id=?", (now, row[0]))
        mode = _mode(con, row[1])
    job = dict(zip(('id', 'round', 'source', 'target', 'expires'), row))
    if mode:
        job['mode'] = mode
    return job


def record(source, job, result, now=None, owner=None):
    now = int(time.time() if now is None else now)
    if not route_probe.job_ok(job):
        return False
    if job['source'] != source or not route_probe.result_ok(result):
        return False
    if ('exit_peer' in result or 'exit_native' in result) and job['target'] not in route_probe.INTERNET:
        return False
    with closing(db()) as con, con:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_jobs'").fetchone():
            return False
        mode = _mode(con, job['round'])
        if job.get('mode') != mode or (mode == 'ping' and 'trace' in result) or (not mode and 'trace' not in result):
            return False
        cur = con.execute("""UPDATE route_jobs SET state='done',result=?
            WHERE id=? AND round_id=? AND source=? AND target=? AND expires=? AND owner=?
            AND expires>? AND state='leased' AND dispatched>?""",
            (json.dumps(result), job['id'], job['round'], source, job['target'], job['expires'], owner or owner_for(source), now, now - LEASE))
        if cur.rowcount != 1:
            return False
        ping = result.get('ping') or {}
        failed = not ping.get('sent') or ping.get('received', 0) * 2 <= ping['sent']
        con.execute("""UPDATE route_jobs SET state=? WHERE round_id=? AND source='controller'
            AND target=? AND state='conditional'""", ('queued' if failed else 'skipped', job['round'], job['target']))
        return True


def _local_job(job):
    result = route_probe.run(job['target'], ping_only=True) if job.get('mode') == 'ping' else route_probe.run(job['target'])
    record('controller', job, result)


def run_local():
    with ThreadPoolExecutor(max_workers=SOURCE_PARALLEL) as pool:
        running = set()
        while True:
            done = {f for f in running if f.done()}
            for future in done:
                future.result()
            running -= done
            job = take('controller', ping=True) if len(running) < SOURCE_PARALLEL else None
            if job:
                running.add(pool.submit(_local_job, job))
                continue
            with closing(db_readonly()) as con:
                active = con.execute("""SELECT 1 FROM route_jobs WHERE source='controller' AND expires>?
                    AND state IN ('queued','leased','conditional') LIMIT 1""", (int(time.time()),)).fetchone()
            if not active and not running:
                return
            if running:
                wait(running, timeout=.25, return_when=FIRST_COMPLETED)
            else:
                time.sleep(.25)


def results(rid):
    with closing(db_readonly()) as con:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_rounds'").fetchone():
            return []
        return [{'source': s, 'target': t, 'state': state, 'result': json.loads(r) if r else None, 'at': at}
                for s, t, state, r, at in con.execute(
                    'SELECT source,target,state,result,dispatched FROM route_jobs WHERE round_id=? ORDER BY rowid', (rid,))]


def response(req, source, key, owner):
    if req.get('diag_v') != 1 or type(req.get('diag_v')) is not int:
        return {}
    try:
        job = take(source, owner=owner, ping=req.get('ping_v') == 1)
    except sqlite3.Error:
        return {}
    return {'diagnostics': route_probe.offer(key, source, req['nonce'], job)} if job else {}


def agent_result(req):
    from modules.agent_registration import session_of
    if session_of(req, 'route-result') is None:
        return {'status': 'error'}
    from modules.agent_registration import _SESSIONS
    owner = _SESSIONS[req['session_id']][1]
    ok = record(req['gateway_ip'], req.get('job'), req.get('result'), owner=owner)
    return {'status': 'ok' if ok else 'error'}


def client_source(public, connect=None):
    import peer_issue
    with closing((connect or db_readonly)()) as con:
        row = next((r for r in peer_issue.rows(con) if r['public_key'] == public and r['kind'] == 'client'), None)
        return row['wg_ip'] if row and public not in peer_issue.paused(con) else None


def client_result(req):
    from modules.client_config import authentic
    who = authentic(req, 'route-result')
    source = client_source(who[0]) if who else None
    return {'status': 'ok' if source and record(source, req.get('job'), req.get('result'), owner=who[0]) else 'error'}
