"""Delete a peer completely: WireGuard, database and every agent.

The key stays in removed_peers and travels with each export, so an agent also removes a peer it
does not remember adding (for example after the agent was installed again).
"""
from contextlib import closing
import time

import host
from modules.gateway_db import db
from settings import Invalid

TABLE = 'CREATE TABLE IF NOT EXISTS removed_peers (public_key TEXT PRIMARY KEY, wg_ip TEXT NOT NULL, removed INTEGER NOT NULL)'
SETTLE = 30  # Seconds in which a peer list read before the deletion may still arrive.
KEEP = 200
EXPIRE = 30 * 86400  # By then every agent that is still used has heard of it.


def tables(con):
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def removed(con):
    """{public key: time}, newest first."""
    if 'removed_peers' not in tables(con):
        return {}
    return dict(con.execute('SELECT public_key,removed FROM removed_peers ORDER BY removed DESC LIMIT ?', (KEEP,)))


def delete(interface, ip, key):
    """Everything about this address and key. Returns the role it had."""
    with closing(db()) as con:
        con.execute(TABLE)
        con.commit()
        con.execute('BEGIN IMMEDIATE')
        try:
            have = tables(con)
            known = con.execute('SELECT role FROM gateways WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone()
            listed = con.execute('SELECT 1 FROM wg_peer_registry WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone()
            issued = 'issued_peers' in have and con.execute('SELECT 1 FROM issued_peers WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone()
            if not (known or listed or issued):
                raise Invalid('Peer đã thay đổi hoặc không còn. Hãy tải lại trang.')
            for table, where, values in (
                    ('gateway_peers', 'client_ip=? OR gateway_ip=?', (ip, ip)),
                    ('gateway_peer_denials', 'peer_public_key=? OR gateway_ip=?', (key, ip)),
                    ('gateways', 'wg_ip=? AND public_key=?', (ip, key)),
                    ('wg_peer_registry', 'wg_ip=? AND public_key=?', (ip, key)),
                    ('issued_peers', 'wg_ip=? AND public_key=?', (ip, key)),
                    ('issued_secrets', 'public_key=?', (key,)),
                    ('paused_peers', 'public_key=?', (key,)),
                    ('peer_shares', 'public_key=?', (key,)),
                    ('gateway_addresses', 'public_key=?', (key,)),  # An address that it waited for is free again.
                    ('left_addresses', 'public_key=?', (key,)),
                    ('gateway_keys', 'public_key=?', (key,)),
                    ('device_limits', 'public_key=?', (key,)),
                    ('admin_api_labels', 'wg_ip=? AND public_key=?', (ip, key)),
                    ('admin_gateway_roles', 'wg_ip=? AND public_key=?', (ip, key))):
                if table in have:
                    con.execute('DELETE FROM %s WHERE %s' % (table, where), values)
            con.execute('DELETE FROM removed_peers WHERE removed<?', (int(time.time()) - EXPIRE,))
            con.execute('INSERT OR REPLACE INTO removed_peers VALUES(?,?,?)', (key, ip, int(time.time())))
            if key in host.output('wg', 'show', interface, 'peers').split():
                host.output('wg', 'set', interface, 'peer', key, 'remove')
            con.commit()
        except BaseException:
            con.rollback()
            raise
    return known[0] if known else 'client'


def gone(interface):
    """Records of peers that WireGuard no longer has: [(address, key)]. Peers given out here come back by themselves."""
    live = set(host.output('wg', 'show', interface, 'peers').split())
    with closing(db()) as con:
        kept = {r[0] for r in con.execute('SELECT public_key FROM issued_peers')} if 'issued_peers' in tables(con) else set()
        return [(ip, key) for ip, key in con.execute('SELECT wg_ip,public_key FROM wg_peer_registry WHERE active=0 ORDER BY wg_ip')
                if key not in live and key not in kept]
