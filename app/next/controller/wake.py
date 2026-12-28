"""Switch on a computer behind a gateway: the agent there sends the packet that its network card waits for.

The order travels in the signed list and is only in it for a minute, so an agent that was away does not
switch on a computer hours later.
"""
from contextlib import closing
import json
import re
import secrets
import time

from modules.gateway_db import db, db_readonly
import peer_issue
from peer_removal import tables
from settings import Invalid
import version
from wgenv import DATA

VALID, SINCE = 60, 113
MACHINES = 'CREATE TABLE IF NOT EXISTS wake_machines (id INTEGER PRIMARY KEY, gateway_key TEXT NOT NULL, name TEXT NOT NULL, mac TEXT NOT NULL, UNIQUE(gateway_key,mac))'
ORDERS = 'CREATE TABLE IF NOT EXISTS wake_sent (id TEXT PRIMARY KEY, gateway_key TEXT NOT NULL, mac TEXT NOT NULL, at INTEGER NOT NULL)'


def order(con, key, now=time.time):
    """What the signed list of this gateway carries."""
    since = int(now()) - VALID
    rows = con.execute('SELECT id,mac FROM wake_sent WHERE gateway_key=? AND at>=? ORDER BY at,rowid', (key, since)).fetchall()[-20:] if 'wake_sent' in tables(con) else []
    names = con.execute('SELECT name,mac FROM wake_machines WHERE gateway_key=? ORDER BY name', (key,)).fetchall() if 'wake_machines' in tables(con) else []
    return {'wakes': [{'name': n, 'mac': m} for n, m in names],  # From version 117: for the page of that agent.
            # An agent before 117 only knows `wake`, the last one.
            **({'wake': {'id': rows[-1][0], 'mac': rows[-1][1]}, 'wake_orders': [{'id': i, 'mac': m} for i, m in rows]} if rows else {})}


def reports():
    """{gateway: {order: what stopped it}}"""
    try:
        found = json.loads((DATA / 'controller-agent-acks.json').read_text(encoding='utf-8'))['reports']
        return {ip: {w['order']: w['problem'] for w in [r.get('wake'), *(r.get('woken') or [])] if w} for ip, r in found.items() if isinstance(r, dict)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def card(value):
    text = re.sub('[^0-9A-Fa-f]', '', str(value or '')).lower()
    if len(text) != 12 or not re.fullmatch('[0-9A-Fa-f:. -]+', str(value)) or text in ('0' * 12, 'f' * 12):
        raise Invalid('Địa chỉ MAC phải có dạng AA:BB:CC:DD:EE:FF.')
    return ':'.join(text[i:i + 2] for i in range(0, 12, 2))


def why_not(gateway):
    if version.number(gateway.get('version')) < SINCE:
        return 'Agent của gateway này cần bản %d trở lên.' % SINCE
    return '' if gateway['endpoint'] else 'Gateway này đang mất kết nối với VPS.'


def view(data):
    said, now, active = reports(), int(time.time()), peer_issue.gateways(data)
    with closing(db_readonly()) as con:
        have = tables(con)
        machines = con.execute('SELECT id,gateway_key,name,mac FROM wake_machines ORDER BY name').fetchall() if 'wake_machines' in have else []
        orders = {(r[0], r[1]): r[2:] for r in con.execute('SELECT gateway_key,mac,id,at FROM wake_sent ORDER BY at,rowid')} if 'wake_sent' in have else {}
    by_key, result = {g['public_key']: g for g in active}, []
    for number, key, name, mac in machines:
        g, last, state = by_key.get(key), orders.get((key, mac)), ''
        if g and last and now - last[1] < 600:
            done = said.get(g['wg_ip'], {})
            state = ('LỖI: ' + done[last[0]] if done[last[0]] else 'Đã gửi tín hiệu bật') if last[0] in done else 'Đang gửi…' if now - last[1] <= VALID else 'Gateway chưa trả lời'
        result.append({'id': number, 'name': name, 'mac': mac, 'gateway': g['wg_ip'] if g else '', 'state': state, 'why': why_not(g) if g else 'Gateway này không còn hoạt động.'})
    return {'machines': result, 'gateways': [{'wg_ip': g['wg_ip'], 'label': g['label'] or g['machine'] or 'Gateway', 'why': why_not(g)} for g in active]}


def change(data, form):
    """add, remove or send. Returns a line for the journal."""
    action = form.get('action')
    with closing(db()) as con, con:
        con.execute(MACHINES)
        con.execute(ORDERS)
        if action == 'add':
            name, mac = ' '.join(str(form.get('name') or '').split()), card(form.get('mac'))
            gateway = next((g for g in peer_issue.gateways(data) if g['wg_ip'] == form.get('gateway')), None)
            if not 1 <= len(name) <= 60 or not name.isprintable():
                raise Invalid('Tên máy phải từ 1 đến 60 ký tự.')
            if gateway is None:
                raise Invalid('Hãy chọn gateway nằm cùng mạng LAN với máy cần bật.')
            if con.execute('SELECT count(*) FROM wake_machines').fetchone()[0] >= 100:
                raise Invalid('Tối đa 100 máy.')
            if con.execute('SELECT 1 FROM wake_machines WHERE gateway_key=? AND mac=?', (gateway['public_key'], mac)).fetchone():
                raise Invalid('Máy có MAC này đã nằm trong danh sách.')
            con.execute('INSERT INTO wake_machines(gateway_key,name,mac) VALUES(?,?,?)', (gateway['public_key'], name, mac))
            return 'Đã thêm %s (%s) vào danh sách bật từ xa' % (name, mac)
        row = con.execute('SELECT gateway_key,name,mac FROM wake_machines WHERE id=?', (form.get('id'),)).fetchone()
        if row is None:
            raise Invalid('Máy này không còn trong danh sách. Hãy tải lại trang.')
        if action == 'remove':
            con.execute('DELETE FROM wake_machines WHERE id=?', (form['id'],))
            con.execute('DELETE FROM wake_sent WHERE gateway_key=? AND mac=?', (row[0], row[2]))
            return 'Đã xóa %s khỏi danh sách bật từ xa' % row[1]
        if action != 'send':
            raise Invalid('Yêu cầu không hợp lệ.')
        gateway = next((g for g in peer_issue.gateways(data) if g['public_key'] == row[0]), None)
        problem = why_not(gateway) if gateway else 'Gateway của máy này không còn hoạt động.'
        if problem:
            raise Invalid(problem)
        con.execute('DELETE FROM wake_sent WHERE at<? OR gateway_key=? AND mac=?', (int(time.time()) - 86400, row[0], row[2]))
        con.execute('INSERT INTO wake_sent VALUES(?,?,?,?)', (secrets.token_hex(8), row[0], row[2], int(time.time())))
        return 'Đã nhờ gateway %s bật máy %s' % (gateway['label'] or gateway['wg_ip'], row[1])
