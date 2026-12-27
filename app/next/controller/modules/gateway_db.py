"""The Controller database. Same tables as before; existing files are not altered."""
import sqlite3

from wgenv import DB

SCHEMA = '''
CREATE TABLE IF NOT EXISTS gateways (id INTEGER PRIMARY KEY AUTOINCREMENT, wg_ip TEXT UNIQUE, role TEXT,
  public_key TEXT UNIQUE, endpoint TEXT, gateway_ip TEXT, updated INTEGER);
CREATE TABLE IF NOT EXISTS gateway_peers (id INTEGER PRIMARY KEY AUTOINCREMENT, gateway_ip TEXT NOT NULL,
  client_ip TEXT NOT NULL, enabled INTEGER DEFAULT 1, updated INTEGER, allowed_ips TEXT, public_key TEXT,
  endpoint TEXT, UNIQUE(gateway_ip, client_ip));
CREATE INDEX IF NOT EXISTS idx_gateway_peers_gateway ON gateway_peers(gateway_ip);
CREATE INDEX IF NOT EXISTS idx_gateway_peers_client ON gateway_peers(client_ip);
CREATE TABLE IF NOT EXISTS wg_peer_registry (public_key TEXT PRIMARY KEY, wg_ip TEXT NOT NULL UNIQUE, endpoint TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)), last_seen INTEGER NOT NULL, removed_at INTEGER);
CREATE TABLE IF NOT EXISTS gateway_peer_denials (gateway_ip TEXT NOT NULL, peer_public_key TEXT NOT NULL,
  revoked_at INTEGER NOT NULL, reason TEXT, PRIMARY KEY (gateway_ip, peer_public_key));
CREATE INDEX IF NOT EXISTS idx_wg_peer_registry_active ON wg_peer_registry(active);
CREATE INDEX IF NOT EXISTS idx_gateway_peer_denials_peer ON gateway_peer_denials(peer_public_key);
'''
REQUIRED = {'gateways': {'wg_ip', 'role', 'public_key', 'endpoint', 'updated'},
            'gateway_peers': {'gateway_ip', 'client_ip', 'enabled', 'updated', 'allowed_ips', 'public_key'},
            'wg_peer_registry': {'public_key', 'wg_ip', 'endpoint', 'active', 'last_seen', 'removed_at'},
            'gateway_peer_denials': {'gateway_ip', 'peer_public_key', 'revoked_at', 'reason'}}


def db():
    return sqlite3.connect(str(DB), timeout=30)


def db_readonly():
    return sqlite3.connect(DB.resolve().as_uri() + '?mode=ro', uri=True, timeout=10)


def address_orders(con):
    """{public key: order} of gateways that got another VPN address, see gateway_address."""
    if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gateway_addresses'").fetchone():
        return {}
    names = ('public_key', 'id', 'old_ip', 'new_ip', 'state', 'problem', 'changed')
    return {r[0]: dict(zip(names, r)) for r in con.execute('SELECT %s FROM gateway_addresses' % ','.join(names))}


def address_now(con, ip):
    """The present address of a gateway that settings.json may still call by the earlier one."""
    return next((r['new_ip'] for r in address_orders(con).values() if r['state'] == 'done' and r['old_ip'] == ip), ip)


def init_db(path=DB):
    con = sqlite3.connect(str(path), timeout=30)
    try:
        con.executescript(SCHEMA)
        con.commit()
    finally:
        con.close()


def problem(path):
    """Why this file cannot be used as a Controller database, or ''."""
    try:
        con = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=5)
        try:
            if con.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                return 'tệp bị hỏng'
            for table, columns in REQUIRED.items():
                missing = columns - {r[1] for r in con.execute('PRAGMA table_info("%s")' % table)}
                if missing:
                    return 'thiếu %s.%s' % (table, ', '.join(sorted(missing)))
        finally:
            con.close()
    except (sqlite3.Error, OSError) as exc:
        return 'không đọc được (%s)' % exc
    return ''
