"""SQLite database of an agent installed through /install.

It holds the settings, the peers received from the Controller, the keys this agent
manages, the endpoint history and a short sync log. The file contains the
registration key, so it is readable by its owner only.
"""
import base64
from contextlib import closing
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time

import keep
import suite

SECRET = ('config', 'previous', 'key_change')  # They hold the registration key.
STATE = Path(os.environ.get('NAS_STATE_DIR', '/state'))  # One interface.
ROOT = Path(os.environ.get('NAS_ROOT', STATE))  # The whole container.
COOKIE = 'wg_agent_session'  # Scoped to /agent; the old name may still exist at /.
SESSION_SECONDS = 12 * 3600
LOG_ROWS = 500
CANDIDATE = None  # Set only by the installer, before the agent is configured.
SCHEMA = '''
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS peers(public_key TEXT PRIMARY KEY, wg_ip TEXT NOT NULL, allowed_ips TEXT NOT NULL,
  endpoint TEXT, first_seen INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS managed(public_key TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS endpoint_history(public_key TEXT PRIMARY KEY, record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sync_log(id INTEGER PRIMARY KEY, time INTEGER NOT NULL, event TEXT NOT NULL);
'''


def path():
    return STATE / 'agent.db'


def setup_flag():
    return STATE / 'setup-requested'


def manager_path():
    return ROOT / 'manager.json'


def manager():
    """Shared login and the managed interfaces, or None before the first setup."""
    try:
        data = json.loads(suite.read_text(manager_path()))
    except FileNotFoundError:
        return None
    if not isinstance(data, dict) or data.get('version') != 1:
        raise ValueError('Invalid manager.json')
    return data


def _session_mark(session, end):
    """Tied to the password and server epoch: logout/reset ends copied cookies."""
    data = manager()
    return hmac.new(session.encode(), ('%s:%s:%s' % (end, data['auth']['hash'], data.get('session_epoch', 0))).encode(), hashlib.sha256).hexdigest()


def revoke_sessions():
    data = manager()
    if isinstance(data, dict):
        target = manager_path()
        temporary = target.with_name(target.name + '.tmp')
        temporary.write_text(json.dumps(dict(data, session_epoch=int(data.get('session_epoch', 0)) + 1), ensure_ascii=False), encoding='utf-8')
        suite.put_in_place(temporary, target)


def new_session(session):
    end = int(time.time()) + SESSION_SECONDS
    return '%d.%s' % (end, _session_mark(session, end))


def session_ok(cookies, session):
    """Every page of this program can check it: they share the secret, not a list."""
    end, _, mark = dict(p.strip().partition('=')[::2] for p in cookies.split(';')).get(COOKIE, '').partition('.')
    if not session or not re.fullmatch('[0-9]{1,12}', end) or int(end) < time.time() or not manager():
        return False
    return hmac.compare_digest(mark.encode(), _session_mark(session, end).encode())


def otp_flag(name):
    """There while the Controller of this interface wants a code of a phone at every sign-in to this web page."""
    return ROOT / name / 'need-otp'


def otp_required():
    """By the Controller of any interface that is still in use, gateway or client."""
    return any(path.parent.name in {i['interface'] for i in (manager() or {}).get('instances', ())} or (path.parent / 'client.json').exists() for path in ROOT.glob('*/need-otp'))


def connect():
    con = sqlite3.connect(path(), timeout=5)
    con.execute('PRAGMA secure_delete=ON')  # A key that was replaced does not stay in a free part of the file.
    con.row_factory = sqlite3.Row
    return con


def setting(key, default=None):
    if not path().exists():
        return default
    with closing(connect()) as con:
        try:
            row = con.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
        except sqlite3.OperationalError:
            if con.execute("SELECT 1 FROM sqlite_master WHERE name='settings'").fetchone():
                raise
            return default
    return json.loads(keep.unseal(row[0])) if row else default


def set_keepalive(database, seconds):
    """Change it in the settings of one interface. True when it was different."""
    if not database.exists():
        return False
    with closing(sqlite3.connect(database, timeout=5)) as con, con:
        con.execute('BEGIN IMMEDIATE')
        row = con.execute("SELECT value FROM settings WHERE key='config'").fetchone()
        config = json.loads(keep.unseal(row[0])) if row else None
        if not config or config.get('persistent_keepalive') == seconds:
            return False
        con.execute("UPDATE settings SET value=? WHERE key='config'", (keep.seal(json.dumps(dict(config, persistent_keepalive=seconds))),))
        return True


def put(key, value):
    """Change one setting of this interface."""
    text = json.dumps(value)
    with closing(connect()) as con, con:
        con.execute('INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, keep.seal(text) if key in SECRET else text))


def saved_config(database):
    """Settings of another interface, or None before it is set up."""
    if not database.exists():
        return None
    try:
        with closing(sqlite3.connect(database, timeout=5)) as con:
            row = con.execute("SELECT value FROM settings WHERE key='config'").fetchone()
        return json.loads(keep.unseal(row[0])) if row else None
    except (sqlite3.OperationalError, keep.Foreign):
        return None


def keepalive(database):
    """Seconds between packets to clients, or None before the interface is set up."""
    config = saved_config(database)
    return config and config.get('persistent_keepalive', 25)


def configured():
    return setting('config') is not None


def load_config():
    """Settings for the agent: the database first, then the older config.json."""
    if CANDIDATE is not None:
        return dict(CANDIDATE)
    config = setting('config')
    if config is not None:
        # Five seconds was the default before 82 and made a returning client wait.
        return dict(config, sync_interval=2) if config.get('sync_interval') == 5 else config
    with open(Path(__file__).with_name('config.json'), encoding='utf-8') as handle:
        return json.load(handle)


def _write_peers(con, desired, now):
    """Store the Controller peer list; return readable changes."""
    old = {r['public_key']: r for r in con.execute('SELECT * FROM peers')}
    changes = []
    for key, p in desired.items():
        row = old.get(key)
        values = (p['wg_ip'], p['allowed_ips'], p.get('endpoint'))
        if row is not None and values == (row['wg_ip'], row['allowed_ips'], row['endpoint']):
            continue
        if row is None:
            changes.append('Thêm ' + p['wg_ip'] + ' · ' + p['allowed_ips'])
        elif row['allowed_ips'] != p['allowed_ips']:
            changes.append('Đổi AllowedIPs ' + p['wg_ip'] + ' · ' + row['allowed_ips'] + ' → ' + p['allowed_ips'])
        con.execute('INSERT INTO peers VALUES(?,?,?,?,?,?) ON CONFLICT(public_key) DO UPDATE SET '
                    'wg_ip=excluded.wg_ip,allowed_ips=excluded.allowed_ips,endpoint=excluded.endpoint,'
                    'updated=excluded.updated', (key, *values, now, now))
    for key in old.keys() - desired.keys():
        changes.append('Controller bỏ ' + old[key]['wg_ip'])
        con.execute('DELETE FROM peers WHERE public_key=?', (key,))
    return changes


def _write_log(con, events, now):
    if events:
        con.executemany('INSERT INTO sync_log(time,event) VALUES(?,?)', [(now, e[:300]) for e in events])
        con.execute('DELETE FROM sync_log WHERE id <= (SELECT MAX(id) FROM sync_log) - ?', (LOG_ROWS,))


def managed_network(config):
    """Client addresses served by the Controller. Older settings do not name them."""
    return ipaddress.ip_network(config.get('wg_network', '100.100.100.0/24'))


def install(config, mode, identity, desired, managed=(), history=None):
    """Create or update the database in one transaction."""
    now = int(time.time())
    # Create the file with private permissions before SQLite writes the key to it.
    os.close(os.open(path(), os.O_CREAT | os.O_RDWR, 0o600))
    with closing(connect()) as con:
        for statement in SCHEMA.split(';'):
            con.execute(statement)
        with con:
            con.execute('BEGIN IMMEDIATE')
            row = con.execute("SELECT value FROM settings WHERE key='identity'").fetchone()
            if row is None or json.loads(row[0]) != identity:
                # Ownership of peers never carries over to another interface or key.
                for table in ('managed', 'endpoint_history', 'peers'):
                    con.execute('DELETE FROM ' + table)
                con.executemany('INSERT INTO managed VALUES(?)', [(k,) for k in managed])
                con.executemany('INSERT INTO endpoint_history VALUES(?,?)',
                                [(k, json.dumps(v)) for k, v in (history or {}).items()])
            row = con.execute("SELECT value FROM settings WHERE key='config'").fetchone()
            previous = json.loads(keep.unseal(row[0])) if row else None
            moved = previous and any(previous[k] != config[k] for k in ('controller', 'port'))
            values = {'version': 1, 'config': config, 'mode': mode, 'identity': identity, 'installed_at': now}
            if moved:
                values['previous'] = previous
                # Another Controller sees other endpoints; do not treat them as roaming.
                con.execute('DELETE FROM endpoint_history')
            con.executemany('INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                            [(k, keep.seal(json.dumps(v)) if k in SECRET else json.dumps(v)) for k, v in values.items()])
            _write_log(con, ['Lưu cài đặt · %s · %s · Controller %s:%s' % (identity['interface'], mode, config['controller'], config['port'])] + _write_peers(con, desired, now), now)


def load_managed_keys():
    with closing(connect()) as con:
        return {r[0] for r in con.execute('SELECT public_key FROM managed')}


def save_managed_keys(keys):
    with closing(connect()) as con, con:
        con.execute('BEGIN IMMEDIATE')
        con.execute('DELETE FROM managed')
        con.executemany('INSERT INTO managed VALUES(?)', [(k,) for k in sorted(keys)])


def load_endpoint_history():
    with closing(connect()) as con:
        return {r[0]: json.loads(r[1]) for r in con.execute('SELECT * FROM endpoint_history')}


def save_endpoint_history(peers):
    with closing(connect()) as con, con:
        con.execute('BEGIN IMMEDIATE')
        con.execute('DELETE FROM endpoint_history')
        con.executemany('INSERT INTO endpoint_history VALUES(?,?)',
                        [(k, json.dumps(v)) for k, v in sorted(peers.items())])


_LAST_DESIRED = None


def record_desired(desired):
    """Called for every export; touches the disk only when something changed."""
    global _LAST_DESIRED
    view = {k: (p['wg_ip'], p['allowed_ips'], p.get('endpoint')) for k, p in desired.items()}
    if view == _LAST_DESIRED:
        return
    now = int(time.time())
    with closing(connect()) as con, con:
        con.execute('BEGIN IMMEDIATE')
        _write_log(con, _write_peers(con, desired, now), now)
    _LAST_DESIRED = view


LOG_DAYS, USUAL_DAYS = (7, 30, 180), 180


def log_days():
    """How long the journal of this interface is kept."""
    value = setting('log_days')
    return value if value in LOG_DAYS else USUAL_DAYS


def forget(before):
    """Delete older lines."""
    with closing(connect()) as con, con:
        con.execute('DELETE FROM sync_log WHERE time<?', (before,))


def record_event(event):
    with closing(connect()) as con, con:
        _write_log(con, [event], int(time.time()))


def snapshot():
    with closing(connect()) as con:
        managed = {r[0] for r in con.execute('SELECT public_key FROM managed')}
        peers = [dict(r, managed=r['public_key'] in managed) for r in con.execute('SELECT * FROM peers')]
        events = [dict(r) for r in con.execute('SELECT time,event FROM sync_log ORDER BY id DESC LIMIT 50')]
    return peers, events


def hash_login(username, password):
    salt = secrets.token_hex(16)
    return {'username': username, 'salt': salt, 'hash': _derive(password, salt)}


def _derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()


GUESS_LOCK = threading.Lock()  # One slow hash at a time, also under a password attack.


class TooMany(ValueError):
    pass


class Guesses:
    """Wrong passwords of the last minute. Asked and told under GUESS_LOCK."""
    def __init__(self, limit):
        self.limit, self.wrong = limit, {}

    def full(self, source=''):
        now = time.monotonic()
        self.wrong = {k: v for k, v in self.wrong.items() if v[1] > now}
        return self.wrong.get(source, (0, 0))[0] >= self.limit

    def add(self, source=''):
        self.wrong[source] = (self.wrong.get(source, (0, 0))[0] + 1, time.monotonic() + 60)


GUESSES = Guesses(5)  # For each address, on the sign-in page.


class Login:
    """Check a Basic header. `expected` returns the only header value to accept, so
    the existing pages keep comparing the header themselves."""
    def __init__(self, auth):
        self.auth = auth
        self.accepted = None
        self.guesses = Guesses(10)

    def use(self, auth):
        """The account as it is now: the password may have changed."""
        with GUESS_LOCK:
            if auth != self.auth:
                self.auth, self.accepted = auth, None

    def _matches(self, username, password):
        good = hmac.compare_digest(_derive(password, self.auth['salt']), self.auth['hash'])
        return hmac.compare_digest(username.encode(), self.auth['username'].encode()) and good

    def check(self, username, password, source=''):
        """Five wrong tries lock that address for a minute."""
        with GUESS_LOCK:
            if GUESSES.full(source):
                raise TooMany('Sai quá nhiều lần. Hãy thử lại sau một phút.')
            if len(password) <= 128 and self._matches(username, password):
                GUESSES.wrong.pop(source, None)
                return True
            GUESSES.add(source)
            return False

    def expected(self, header):
        """The header that was right before stays right while others guess."""
        with GUESS_LOCK:
            if self.accepted is not None and hmac.compare_digest(header.encode(), self.accepted.encode()):
                return self.accepted
            try:
                if not header.startswith('Basic ') or len(header) > 1024 or self.auth.get('totp') or otp_required() or self.guesses.full():  # A header has no code of a phone.
                    raise ValueError
                username, _, password = base64.b64decode(header[6:], validate=True).decode().partition(':')
                if self._matches(username, password):
                    self.accepted = header
                    return header
                self.guesses.add()
            except ValueError:
                pass
            return 'Basic ' + secrets.token_hex(32)
