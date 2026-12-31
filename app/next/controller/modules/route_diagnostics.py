"""Route rounds shared by the web process and encrypted sync server."""
from contextlib import closing
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
import ipaddress
import secrets
import sqlite3
import threading
import time

from modules.gateway_db import db, db_readonly
import route_probe

MAX_CELLS = 512
SOURCE_PARALLEL = route_probe.PARALLEL
PARALLEL = 2 * SOURCE_PARALLEL
LEGACY_PARALLEL = 4
SEEN_INTERVAL = 30
LEASE = 120
GAP = 2
SCHEMA = '''
CREATE TABLE IF NOT EXISTS route_rounds (id TEXT PRIMARY KEY, created INTEGER, expires INTEGER);
CREATE TABLE IF NOT EXISTS route_capabilities (source TEXT PRIMARY KEY, owner TEXT);
CREATE TABLE IF NOT EXISTS route_ping_capabilities (source TEXT PRIMARY KEY, owner TEXT, seen INTEGER);
CREATE TABLE IF NOT EXISTS route_round_modes (round_id TEXT PRIMARY KEY, mode TEXT);
CREATE TABLE IF NOT EXISTS route_round_sources (round_id TEXT PRIMARY KEY, source TEXT);
CREATE TABLE IF NOT EXISTS route_snapshots (round_id TEXT PRIMARY KEY, body TEXT);
CREATE TABLE IF NOT EXISTS route_jobs (
 id TEXT PRIMARY KEY, round_id TEXT, source TEXT, target TEXT, expires INTEGER, owner TEXT,
 state TEXT, dispatched INTEGER DEFAULT 0, result TEXT);
CREATE INDEX IF NOT EXISTS route_jobs_source ON route_jobs(source,state,expires);
'''


def vpn_address(value, network):
    """Return a tunnel address only when it belongs to the Controller's current subnet."""
    try:
        address = route_probe.address(value)
        return address if ipaddress.ip_address(address) in network else None
    except (ValueError, TypeError):
        return None


def inventory():
    """Build permissions from the same exports used to configure each machine."""
    import peer_issue
    import settings
    from modules.gateway_manager import export_gateway
    from modules.agent_registration import _controller_wg_ip
    data = settings.read('settings.json')
    network = ipaddress.ip_network(data['network'])
    controller = vpn_address(_controller_wg_ip(), network)
    if not controller:
        raise ValueError('Địa chỉ Controller không thuộc dải VPN hiện tại.')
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
        ip = vpn_address(row['wg_ip'], network)
        if ip and row['public_key'] not in paused:
            targets.add(ip)
    for ip, role, public in gateways:
        if public in paused or not vpn_address(ip, network):
            continue
        targets.add(route_probe.address(ip))
        if role not in ('gateway', 'dual') and caps.get(ip) != public:
            continue
        peers = export_gateway(ip)['peers']
        permissions[ip] = {controller, *(target for p in peers if (target := vpn_address(p['wg_ip'], network)))}
    for row in issued:
        if (row['kind'] != 'client' or row['public_key'] not in clients or row['public_key'] in paused
                or not vpn_address(row['wg_ip'], network)):
            continue
        config = peer_issue.for_machine(data, row['wg_ip'], row['public_key'])
        permissions[row['wg_ip']] = {controller, *(target for p in config['peers']
                                                   if (target := vpn_address(p['wg_ip'], network)))}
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


def create_round(source, *, permissions=None, now=None, local=True):
    """Snapshot one peer's authorized destinations and conditional Controller checks."""
    now = int(time.time() if now is None else now)
    permissions = inventory() if permissions is None else permissions
    if source == 'controller' or source not in permissions:
        raise ValueError('Máy nguồn không được cấp quyền.')
    targets = set(permissions[source])
    if not targets or len(targets) * 2 > MAX_CELLS:
        raise ValueError('Số phép đo vượt giới hạn hoặc không có đích.')
    route_probe.address(source)
    for target in targets:
        route_probe.address(target)
    fallback = targets & set(permissions.get('controller', ()))
    owner = owner_for(source)
    if not owner:
        raise ValueError('Không tìm thấy máy được cấp quyền.')
    rid, expiry = secrets.token_hex(16), now + 900
    with closing(db()) as con, con:
        con.executescript(SCHEMA)
        caps = dict(con.execute('SELECT source,owner FROM route_ping_capabilities'))
        supported = caps.get(source) == owner
        pairs = [(source, target, supported) for target in sorted(targets)]
        pairs += [('controller', target, True) for target in sorted(fallback)] if supported else []
        snapshot = [{'source': s, 'target': t, 'supported': ok} for s, t, ok in pairs]
        con.execute('DELETE FROM route_snapshots WHERE round_id IN (SELECT id FROM route_rounds WHERE expires < ?)', (now - 86400,))
        con.execute('DELETE FROM route_jobs WHERE expires < ?', (now - 86400,))
        con.execute('DELETE FROM route_rounds WHERE expires < ?', (now - 86400,))
        con.execute('DELETE FROM route_round_modes WHERE round_id NOT IN (SELECT id FROM route_rounds)')
        con.execute('DELETE FROM route_round_sources WHERE round_id NOT IN (SELECT id FROM route_rounds)')
        con.execute("UPDATE route_jobs SET state='skipped' WHERE round_id IN (SELECT round_id FROM route_round_sources WHERE source=?) AND state IN ('queued','leased','conditional')", (source,))
        con.execute('INSERT INTO route_rounds VALUES(?,?,?)', (rid, now, expiry))
        con.execute('INSERT INTO route_round_modes VALUES(?,?)', (rid, 'ping'))
        con.execute('INSERT INTO route_round_sources VALUES(?,?)', (rid, source))
        con.execute('INSERT INTO route_snapshots VALUES(?,?)', (rid, json.dumps(snapshot)))
        jobs = [(secrets.token_hex(16), rid, source, t, expiry, 'queued', owner) for t in sorted(targets)] if supported else []
        jobs += [(secrets.token_hex(16), rid, 'controller', t, expiry, 'conditional', 'controller') for t in sorted(fallback)] if supported else []
        con.executemany('INSERT INTO route_jobs(id,round_id,source,target,expires,state,owner) VALUES(?,?,?,?,?,?,?)', jobs)
    if local and supported and fallback:
        threading.Thread(target=run_local, daemon=True).start()
    return rid


def round_view(source, now=None):
    """Return only the selected peer's latest round and its fallback measurements."""
    now = int(time.time() if now is None else now)
    empty = {'round': None, 'cells': []}
    with closing(db_readonly()) as con:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_round_sources'").fetchone():
            return empty
        rows = con.execute('''SELECT r.id,r.created,r.expires,s.body FROM route_rounds r
            JOIN route_snapshots s ON s.round_id=r.id JOIN route_round_sources p ON p.round_id=r.id
            WHERE p.source=? ORDER BY r.created DESC,r.rowid DESC LIMIT 2''', (source,)).fetchall()
        if not rows:
            return empty
        rid, created, expires, body = rows[0]
        before = rows[1] if len(rows) > 1 else None
        previous = {(s, t): json.loads(r) for s, t, r in con.execute(
            "SELECT source,target,result FROM route_jobs WHERE round_id=? AND state='done'", (before[0],))} if before else {}
        jobs = {(s, t): (state, at, result) for s, t, state, at, result in con.execute(
            'SELECT source,target,state,dispatched,result FROM route_jobs WHERE round_id=?', (rid,))}
        seen = con.execute('SELECT seen FROM route_ping_capabilities WHERE source=?', (source,)).fetchone()
        cells = json.loads(body)
        for cell in cells:
            pair = cell['source'], cell['target']
            state, at, result = jobs.get(pair, ('queued', 0, None))
            cell['state'] = ('unsupported' if not cell['supported'] or pair[0] == source and not seen else 'skipped' if state == 'skipped'
                             else 'expired' if state != 'done' and now >= expires
                             else 'offline' if pair[0] == source and state != 'done' and (not seen or seen[0] < now - 90)
                             else 'running' if state == 'leased' and now - at < LEASE
                             else 'pending' if state != 'done' else 'done')
            cell['started'] = at
            if cell['state'] == 'running' and result:
                cell.update(json.loads(result))
            cell['last'] = {'result': json.loads(result), 'at': at, 'round': rid} if result and state == 'done' else None
            cell['previous'] = previous.get(pair) if state == 'done' else None
        return {'round': {'id': rid, 'created': created, 'expires': expires},
                'previous_round': {'id': before[0], 'created': before[1]} if before else None, 'cells': cells}


def _mode(con, rid):
    if con.execute("SELECT 1 FROM sqlite_master WHERE name='route_round_modes'").fetchone():
        row = con.execute('SELECT mode FROM route_round_modes WHERE round_id=?', (rid,)).fetchone()
        return row[0] if row else None
    return None


def live_request(req):
    return type(req.get('ping_live_v')) is int and req['ping_live_v'] == 1


def eligible(con, source, now, owner, ping=False, live=False, count=1):
    if not ping or not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_round_sources'").fetchone():
        return []
    limit = SOURCE_PARALLEL if live or source == 'controller' else LEGACY_PARALLEL
    total, leased, recent = con.execute("""SELECT
        count(*) FILTER (WHERE state='leased' AND dispatched>?),
        count(*) FILTER (WHERE source=? AND state='leased' AND dispatched>?),
        count(*) FILTER (WHERE source=? AND dispatched>?)
        FROM route_jobs WHERE dispatched>? AND expires>?
        AND round_id IN (SELECT round_id FROM route_round_sources)""",
        (now - LEASE, source, now - LEASE, source, now - GAP, now - LEASE, now)).fetchone()
    available = min(count, PARALLEL - total, limit - leased, limit - recent)
    if available <= 0:
        return []
    return con.execute("""SELECT id,round_id,source,target,expires FROM route_jobs
        WHERE source=? AND owner=? AND expires>? AND (state='queued' OR (state='leased' AND dispatched<=?))
        AND round_id IN (SELECT round_id FROM route_round_sources) ORDER BY rowid LIMIT ?""",
        (source, owner, now, now - LEASE, available)).fetchall()


def pending(source, now=None, connect=None, owner=None, ping=False, live=False):
    try:
        with closing((connect or db_readonly)()) as con:
            return bool(eligible(con, source, int(time.time() if now is None else now),
                                 owner or owner_for(source), ping, live))
    except sqlite3.Error:
        return False


def take_many(source, now=None, owner=None, ping=False, live=False):
    now = int(time.time() if now is None else now)
    with closing(db()) as con, con:
        con.execute('BEGIN IMMEDIATE')
        rows = eligible(con, source, now, owner or owner_for(source), ping, live,
                        SOURCE_PARALLEL if live else 1)
        if not rows:
            return []
        # Reserve one preview on live leases. An old agent only sends a final result.
        con.executemany("UPDATE route_jobs SET state='leased',dispatched=?,result=? WHERE id=?",
                        [(now, '{}' if live else None, row[0]) for row in rows])
        return [dict(zip(('id', 'round', 'source', 'target', 'expires'), row), mode=_mode(con, row[1]))
                for row in rows]


def take(source, now=None, owner=None, ping=False):
    jobs = take_many(source, now, owner, ping)
    return jobs[0] if jobs else None


def record(source, job, result, now=None, owner=None):
    now = int(time.time() if now is None else now)
    if not route_probe.job_ok(job):
        return False
    preview = isinstance(result, dict) and set(result) == {'preview_ms'}
    if preview and not route_probe.valid_times([result['preview_ms']]):
        return False
    if job['source'] != source or (not preview and not route_probe.result_ok(result)):
        return False
    if ('exit_peer' in result or 'exit_native' in result) and job['target'] not in route_probe.INTERNET:
        return False
    with closing(db()) as con, con:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_jobs'").fetchone():
            return False
        mode = _mode(con, job['round'])
        if mode != 'ping' or job.get('mode') != mode:
            return False
        cur = con.execute("""UPDATE route_jobs SET state=?,result=?
            WHERE id=? AND round_id=? AND source=? AND target=? AND expires=? AND owner=?
            AND expires>? AND state='leased' AND dispatched>? AND (?=0 OR result='{}')""",
            ('leased' if preview else 'done', json.dumps(result), job['id'], job['round'], source,
             job['target'], job['expires'], owner or owner_for(source), now, now - LEASE, int(preview)))
        if preview or cur.rowcount != 1:
            return cur.rowcount == 1
        ping = result.get('ping') or {}
        failed = not ping.get('sent') or ping.get('received', 0) * 2 <= ping['sent']
        con.execute("""UPDATE route_jobs SET state=? WHERE round_id=? AND source='controller'
            AND target=? AND state='conditional'""", ('queued' if failed else 'skipped', job['round'], job['target']))
        return True


def _local_job(job):
    result = route_probe.run(job['target'])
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
                time.sleep(1)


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
        live = live_request(req)
        jobs = take_many(source, owner=owner, ping=req.get('ping_v') == 1, live=live)
    except sqlite3.Error:
        return {}
    if not jobs:
        return {}
    offers = [route_probe.offer(key, source, req['nonce'], job) for job in jobs]
    return {'diagnostics': offers if live else offers[0]}


def agent_result(req):
    from modules.agent_registration import session_of
    if session_of(req, 'route-result') is None:
        return {'status': 'error'}
    from modules.agent_registration import _SESSIONS
    owner = _SESSIONS[req['session_id']][1]
    from modules import peer_checks_api
    ok = peer_checks_api.record(req['gateway_ip'], req.get('job'), req.get('result'), owner=owner)
    return {'status': 'ok' if ok else 'error'}


def client_source(public, connect=None):
    import peer_issue
    with closing((connect or db_readonly)()) as con:
        row = next((r for r in peer_issue.rows(con) if r['public_key'] == public and r['kind'] == 'client'), None)
        return row['wg_ip'] if row and public not in peer_issue.paused(con) else None


def client_result(req):
    from modules.client_config import authentic
    from modules import peer_checks_api
    who = authentic(req, 'route-result')
    source = client_source(who[0]) if who else None
    return {'status': 'ok' if source and peer_checks_api.record(source, req.get('job'), req.get('result'), owner=who[0]) else 'error'}
