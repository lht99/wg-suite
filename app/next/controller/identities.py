"""Machines whose WireGuard key changed. The old key is replaced only on request."""
from contextlib import closing
import json
import sqlite3
import time

from modules.gateway_db import db, db_readonly
from settings import Invalid


def known(ip, key):
    """'new', 'same' or 'conflict' for this address and key, with the stored key."""
    with closing(db_readonly()) as con:
        rows = con.execute('SELECT wg_ip,public_key FROM gateways WHERE wg_ip=? OR public_key=? '
                           'UNION SELECT wg_ip,public_key FROM wg_peer_registry WHERE wg_ip=? OR public_key=?',
                           (ip, key, ip, key)).fetchall()
    other = [r for r in rows if tuple(r) != (ip, key)]
    return ('conflict' if other else 'same' if rows else 'new'), [{'wg_ip': r[0], 'public_key': r[1]} for r in other]


def changed(live):
    """Live peers whose address is stored with another key."""
    with closing(db_readonly()) as con:
        stored = dict(con.execute('SELECT wg_ip,public_key FROM gateways'))
        for ip, key in con.execute('SELECT wg_ip,public_key FROM wg_peer_registry'):
            if ip in live and live[ip] != key:
                stored[ip] = key
    return [{'wg_ip': ip, 'public_key': key, 'old_key': stored[ip]}
            for ip, key in sorted(live.items()) if stored.get(ip) not in (None, '', key)]


def replace(ip, old, new, live):
    """Give the address its new key. Permissions and denials of this address are kept."""
    if old in live.values():
        raise Invalid('Key cũ vẫn đang được dùng trên WireGuard của VPS. Đổi key của peer %s trên VPS trước.' % ip)
    if live.get(ip, new) != new:
        raise Invalid('WireGuard của VPS đang dùng một key khác cho %s. Hãy tải lại trang.' % ip)
    with closing(db()) as con:
        con.execute('BEGIN IMMEDIATE')
        try:
            if con.execute('SELECT 1 FROM gateways WHERE public_key=? AND wg_ip<>? UNION '
                           'SELECT 1 FROM wg_peer_registry WHERE public_key=? AND wg_ip<>?', (new, ip, new, ip)).fetchone():
                raise Invalid('Key mới đang thuộc về một IP khác. Hãy kiểm tra lại IP của máy đó.')
            now = int(time.time())
            hit = con.execute('UPDATE gateways SET public_key=?,endpoint=NULL,updated=? WHERE wg_ip=? AND public_key=?',
                              (new, now, ip, old)).rowcount
            if con.execute('SELECT 1 FROM wg_peer_registry WHERE public_key=?', (new,)).fetchone():
                hit += con.execute('DELETE FROM wg_peer_registry WHERE wg_ip=? AND public_key=?', (ip, old)).rowcount
            else:
                hit += con.execute('UPDATE wg_peer_registry SET public_key=?,endpoint=NULL WHERE wg_ip=? AND public_key=?',
                                   (new, ip, old)).rowcount
            if not hit:
                raise Invalid('Bản ghi đã thay đổi. Hãy tải lại trang.')
            con.execute('UPDATE OR REPLACE gateway_peer_denials SET peer_public_key=? WHERE peer_public_key=?', (new, old))
            con.execute('UPDATE gateway_peers SET public_key=? WHERE client_ip=? AND public_key=?', (new, ip, old))
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for table in {'admin_gateway_roles', 'admin_api_labels', 'issued_peers'} & tables:  # Else a restart of the interface brings the old key back.
                con.execute('UPDATE OR REPLACE %s SET public_key=? WHERE wg_ip=? AND public_key=?' % table, (new, ip, old))
            for table in {'left_addresses', 'paused_peers', 'device_limits'} & tables:
                con.execute('UPDATE OR REPLACE %s SET public_key=? WHERE public_key=?' % table, (new, old))
            for table in {'issued_secrets', 'peer_shares', 'gateway_addresses', 'gateway_keys'} & tables:  # They belong to the old key: its configuration, its links, its orders.
                con.execute('DELETE FROM %s WHERE public_key=?' % table, (old,))
            con.execute('CREATE TABLE IF NOT EXISTS admin_api_audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, '
                        'operation TEXT NOT NULL, target TEXT NOT NULL, before_json TEXT NOT NULL, after_json TEXT NOT NULL)')
            con.execute('INSERT INTO admin_api_audit(ts,operation,target,before_json,after_json) VALUES(?,?,?,?,?)',
                        (now, 'replace_key', ip, json.dumps({'public_key': old}), json.dumps({'public_key': new})))
            con.commit()
        except BaseException:
            con.rollback()
            raise
