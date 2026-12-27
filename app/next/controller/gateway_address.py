"""Another VPN address for a gateway, chosen here and carried out by its agent.

While the order waits, WireGuard on this VPS accepts both addresses of that machine and the database keeps the
earlier one. Everything changes in one step when the agent signs in from the new address. An agent that does not get
through goes back to the earlier address and says why; then nothing has changed here.
"""
from contextlib import closing
import ipaddress
import json
import secrets
import sqlite3
import time

import host
from modules.gateway_db import address_orders, db, db_readonly
import mover
import peer_issue
from peer_removal import tables
import settings
from settings import Invalid
import version
from wgenv import DATA

TABLE = '''CREATE TABLE IF NOT EXISTS gateway_addresses (public_key TEXT PRIMARY KEY, id TEXT NOT NULL, old_ip TEXT NOT NULL,
  new_ip TEXT NOT NULL, state TEXT NOT NULL, problem TEXT NOT NULL, changed INTEGER NOT NULL)'''  # waiting, failed, done, settled
LEFT = []  # Earlier addresses, for the statistics of this process.


def reports():
    """{gateway: {'order', 'problem'}} of agents from version 107, or None where the interface was not made by the agent."""
    try:
        found = json.loads((DATA / 'controller-agent-acks.json').read_text(encoding='utf-8'))['reports']
        return {ip: r['address'] for ip, r in found.items() if isinstance(r, dict) and 'address' in r}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def accept(interface, key, add='', drop=''):
    """Change the addresses that WireGuard here accepts from one machine. Its other networks stay."""
    have = [str(n) for n in peer_issue.live(interface).get(key, ())]
    wanted = [n for n in have if n != drop + '/32'] + ([add + '/32'] if add and add + '/32' not in have else [])
    if wanted and wanted != have:
        host.output('wg', 'set', interface, 'peer', key, 'allowed-ips', ','.join(wanted))


def order(con, key):
    """What the signed list of this gateway carries."""
    row = address_orders(con).get(key)
    return {'address': {'id': row['id'], 'ip': row['new_ip']}} if row and row['state'] == 'waiting' else {}


def why_not(gateway, said):
    """Why the agent of this machine cannot do it, or ''."""
    if said.get(gateway['wg_ip']):
        return ''
    if version.number(gateway.get('version')) < 107:
        return 'Agent của máy này đang ở bản %s. Nâng lên bản 107 trở lên rồi đổi IP tại đây.' % ((gateway.get('version') or '').replace('-win', '') or 'chưa rõ')
    if gateway['wg_ip'] not in said:
        return 'Agent của máy này chưa báo về. Đợi vài giây rồi tải lại trang.'
    return 'Interface trên máy đó không do agent tạo nên agent không đổi IP được. Hãy đổi ở chương trình đã tạo ra nó.'


def view(data):
    said = reports()
    with closing(db_readonly()) as con:
        rows = address_orders(con)
    result = {}
    for g in peer_issue.gateways(data):
        row = rows.get(g['public_key'], {'state': ''})
        result[g['wg_ip']] = {'why': why_not(g, said), 'waiting': row['new_ip'] if row['state'] == 'waiting' else '', 'problem': row['problem'] if row['state'] == 'failed' else ''}
    return result


def choose(data, ip, wanted):
    """Order another address, or take the order back when it is the present one. Returns the address."""
    gateway = next((g for g in peer_issue.gateways(data) if g['wg_ip'] == ip), None)
    if gateway is None:
        raise Invalid('Gateway này không còn hoạt động. Hãy tải lại trang.')
    problem = why_not(gateway, reports())
    if problem:
        raise Invalid(problem)
    if mover.role('old').get('stage') in ('approved', 'finished'):  # A VPS that took over from another one may do it: it is the one in use.
        raise Invalid('Controller đang chuyển sang VPS khác. Hãy đổi IP trên VPS mới.')
    key, wanted = gateway['public_key'], str(wanted or '').strip()
    with closing(db()) as con:
        con.execute(TABLE)
        con.commit()
        con.execute('BEGIN IMMEDIATE')
        try:
            if not con.execute('SELECT 1 FROM gateways WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone():
                raise Invalid('Gateway này đã thay đổi. Hãy tải lại trang.')
            before = address_orders(con).get(key)
            waiting = before['new_ip'] if before and before['state'] == 'waiting' else ''
            if wanted == waiting != '':
                con.rollback()
                return wanted
            if wanted != ip:
                if not wanted:
                    raise Invalid('Hãy nhập IP mới.')
                wanted = peer_issue.free_address(con, data, peer_issue.live(data['interface']), wanted)
                peer_issue.adopt(con, ip, key, 'agent')  # Added elsewhere, for example with WGDashboard.
                con.execute('INSERT OR REPLACE INTO gateway_addresses VALUES(?,?,?,?,?,?,?)', (key, secrets.token_hex(8), ip, wanted, 'waiting', '', int(time.time())))
            else:
                con.execute('DELETE FROM gateway_addresses WHERE public_key=?', (key,))
            accept(data['interface'], key, wanted if wanted != ip else '', waiting)
            con.commit()
        except BaseException:
            con.rollback()
            raise
    return wanted


def renamed(value, old, new):
    """The same data with the new address wherever the earlier one stood alone or as /32."""
    if isinstance(value, dict):
        return {renamed(k, old, new): renamed(v, old, new) for k, v in value.items()}
    if isinstance(value, list):
        return [renamed(v, old, new) for v in value]
    return {old: new, old + '/32': new + '/32'}.get(value, value) if isinstance(value, str) else value


def arrived(ip, key):
    """The agent signed in with its key from an address that is not in the database. True when it was told to."""
    interface = (settings.read('settings.json') or {}).get('interface')
    with closing(db()) as con:
        con.execute('BEGIN IMMEDIATE')
        try:
            row = address_orders(con).get(key)
            if not row or row['state'] != 'waiting' or row['new_ip'] != ip or not interface:
                con.rollback()
                return False
            old, have, now = row['old_ip'], tables(con), int(time.time())
            if any(con.execute('SELECT 1 FROM %s WHERE wg_ip=?' % t, (ip,)).fetchone() for t in ('gateways', 'wg_peer_registry', 'issued_peers') if t in have):
                con.rollback()
                return False
            for table in ('issued_peers', 'gateways', 'wg_peer_registry', 'admin_api_labels', 'admin_gateway_roles'):
                if table in have:
                    con.execute('UPDATE %s SET wg_ip=? WHERE wg_ip=? AND public_key=?' % table, (ip, old, key))
            con.execute('DELETE FROM gateway_peers WHERE gateway_ip=? OR client_ip=?', (ip, ip))  # Left over from a machine that is gone.
            con.execute('DELETE FROM gateway_peer_denials WHERE gateway_ip=?', (ip,))
            con.execute('UPDATE gateway_peers SET gateway_ip=? WHERE gateway_ip=?', (ip, old))
            con.execute('UPDATE gateway_peers SET client_ip=? WHERE client_ip=?', (ip, old))
            con.execute('UPDATE gateway_peer_denials SET gateway_ip=? WHERE gateway_ip=?', (ip, old))
            for number, routes in con.execute('SELECT id,allowed_ips FROM gateway_peers WHERE allowed_ips IS NOT NULL').fetchall():
                changed = ','.join(renamed([r.strip() for r in routes.split(',')], old, ip))
                if changed != routes:
                    con.execute('UPDATE gateway_peers SET allowed_ips=?,updated=? WHERE id=?', (changed, now, number))
            if peer_issue.SECRETS in have:
                for device, text in con.execute('SELECT public_key,settings FROM issued_secrets').fetchall():
                    changed = renamed(json.loads(text), old, ip)
                    if changed != json.loads(text):
                        con.execute('UPDATE issued_secrets SET settings=? WHERE public_key=?', (json.dumps(changed), device))
            peer_issue.leave(con, old, key)
            con.execute("UPDATE gateway_addresses SET state='done',changed=? WHERE public_key=?", (now, key))
            accept(interface, key, ip, old)
            try:
                con.commit()
            except sqlite3.Error:
                accept(interface, key, old)
                raise
        except BaseException:
            con.rollback()
            raise
    LEFT.append(old)
    try:
        file = DATA / 'gateway_cli_keys.json'
        keys = json.loads(file.read_text(encoding='utf-8'))
        if old in keys:
            settings.write_private(file, renamed(keys, old, ip))
    except (OSError, ValueError):
        pass  # Only where keys for the command line were made.
    told(ip, 'THÀNH CÔNG: gateway {name} đã đổi IP từ %s sang %s' % (old, ip))
    return True


def refused(ip, key, said):
    """The agent went back to its earlier address and says why."""
    interface = (settings.read('settings.json') or {}).get('interface')
    with closing(db()) as con:
        row = address_orders(con).get(key)
        if not row or row['state'] != 'waiting' or row['id'] != said['order'] or not said['problem'] or not interface:
            return
        con.execute('BEGIN IMMEDIATE')
        try:
            hit = con.execute("UPDATE gateway_addresses SET state='failed',problem=?,changed=? WHERE public_key=? AND id=? AND state='waiting'", (said['problem'], int(time.time()), key, row['id'])).rowcount
            if hit:
                accept(interface, key, drop=row['new_ip'])
            con.commit()
        except BaseException:
            con.rollback()
            raise
    if hit:
        told(ip, 'LỖI: gateway {name} chưa đổi được IP: ' + said['problem'])


def told(ip, text):
    from modules.applied import note
    note(ip, ip, text.replace('{name}', '\0').replace('{', '(').replace('}', ')').replace('\0', '{gateway}'))


def settle(read, write):
    """In the process of the web page, the only one that writes settings.json."""
    with closing(db_readonly()) as con:
        done = {k: r for k, r in address_orders(con).items() if r['state'] == 'done'}
    for key, row in done.items():
        data = read()
        changed = dict(data, **{k: renamed(data[k], row['old_ip'], row['new_ip']) for k in ('default_gateway', 'gateway_dns') if k in data})
        if changed != data:
            write(changed)
        with closing(db()) as con, con:
            con.execute("UPDATE gateway_addresses SET state='settled' WHERE public_key=? AND id=? AND state='done'", (key, row['id']))
