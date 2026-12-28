"""A new password for the web page of an agent, for an administrator who forgot it.

The password is made here, shown once and never kept. Only its scrypt hash travels, encrypted with the key of that
machine, in the signed answer that it fetches anyway. The agent switches its codes of a phone off as well.
Somebody at the sign-in page of an agent can ask for it; the request waits here beside those of new machines.
"""
from contextlib import closing
import ipaddress
import json
import re
import secrets
import time

import gateway_keys
import pairing_crypto
import peer_issue
from modules import applied
from modules.gateway_db import db, db_readonly
from peer_removal import tables
from reset_password import new_password
from settings import Invalid
import version
from wgenv import NETWORK

VALID, SINCE = 600, 114
TABLE = 'CREATE TABLE IF NOT EXISTS agent_password_orders (public_key TEXT PRIMARY KEY, id TEXT NOT NULL, sealed TEXT NOT NULL, at INTEGER NOT NULL, done INTEGER NOT NULL)'
HELP = 'CREATE TABLE IF NOT EXISTS agent_help (public_key TEXT PRIMARY KEY, id TEXT NOT NULL, code TEXT NOT NULL, at INTEGER NOT NULL, refused INTEGER NOT NULL)'
HOUR = 3600
PAGES = 'CREATE TABLE IF NOT EXISTS agent_pages (public_key TEXT PRIMARY KEY, otp INTEGER NOT NULL)'
REMOTE = 'CREATE TABLE IF NOT EXISTS agent_rdp (public_key TEXT PRIMARY KEY, port INTEGER NOT NULL)'
SETTINGS = 'CREATE TABLE IF NOT EXISTS agent_settings (public_key TEXT PRIMARY KEY, said TEXT NOT NULL)'
_HEARD = {}  # public key -> what this agent said last


def order(con, key, now=time.time):
    """What the answer to this machine carries."""
    row = 'agent_password_orders' in tables(con) and con.execute('SELECT id,sealed,at,done FROM agent_password_orders WHERE public_key=?', (key,)).fetchone()
    refused = 'agent_help' in tables(con) and con.execute('SELECT id FROM agent_help WHERE public_key=? AND refused=1', (key,)).fetchone()
    return {**({'password': {'id': row[0], 'sealed': row[1]}} if row and not row[3] and 0 <= now() - row[2] <= VALID else {}), **({'help_refused': refused[0]} if refused else {})}


def heard(key, page):
    """With every report an agent says about its web page: `password` the last order that it carried out, `help` its open
    request, `otp` whether it asks for codes of a phone. Agents before 114 say nothing."""
    if not isinstance(page, dict) or type(page.get('otp')) is not bool:
        return
    done, wanted, otp = page.get('password'), page.get('help'), page['otp']
    done = done if isinstance(done, str) and len(done) <= 32 else ''
    asks = (wanted['id'], wanted['code']) if isinstance(wanted, dict) and re.fullmatch('[0-9a-f]{16}', str(wanted.get('id'))) and re.fullmatch('[0-9]{8}', str(wanted.get('code'))) else None
    rdp = page.get('rdp')
    rdp = rdp if type(rdp) is int and 0 <= rdp < 65536 else 0  # From version 115, only Windows: the port of Remote Desktop, 0 while it is off.
    now = dict(own_settings(page), otp=otp, rdp=rdp)
    if _HEARD.get(key) == (done, asks, now):
        return
    changes = []
    with closing(db()) as con, con:
        con.execute(TABLE)
        con.execute(HELP)
        con.execute(PAGES)
        con.execute('INSERT OR REPLACE INTO agent_pages VALUES(?,?)', (key, int(otp)))
        con.execute(REMOTE)
        con.execute('INSERT OR REPLACE INTO agent_rdp VALUES(?,?)', (key, rdp))
        con.execute(SETTINGS)
        before = con.execute('SELECT said FROM agent_settings WHERE public_key=?', (key,)).fetchone()
        if before is None or json.loads(before[0]) != now:
            con.execute('INSERT OR REPLACE INTO agent_settings VALUES(?,?)', (key, json.dumps(now)))
            changes = changed(json.loads(before[0]), now) if before else []  # The first report is not news.
        address = con.execute('SELECT wg_ip FROM wg_peer_registry WHERE public_key=? AND active=1', (key,)).fetchone()
        con.execute("UPDATE agent_password_orders SET done=1,sealed='' WHERE public_key=? AND id=?", (key, done))
        known = con.execute('SELECT id FROM agent_help WHERE public_key=?', (key,)).fetchone()
        if known and (asks is None or known[0] != asks[0]):
            con.execute('DELETE FROM agent_help WHERE public_key=?', (key,))
        if asks and (known is None or known[0] != asks[0]):
            con.execute('INSERT INTO agent_help VALUES(?,?,?,?,0)', (key, *asks, int(time.time())))
            print(version.now(), 'Một agent xin đặt lại mật khẩu, chờ duyệt ở mục Gateway', flush=True)
    _HEARD[key] = done, asks, now
    for text in changes if address else ():
        applied.note(address[0], address[0], 'Trên agent {peer}: ' + text)


def own_settings(page):
    """From version 117: what somebody set on that machine itself. Shown and told, never applied."""
    tuned, at = page.get('tuned'), page.get('password_at')
    tuned = tuned if isinstance(tuned, dict) else {}
    keepalive, vps = tuned.get('keepalive'), tuned.get('vps')
    return {'keepalive': keepalive if type(keepalive) is int and 0 <= keepalive <= 65535 else None, 'vps': vps if isinstance(vps, str) and re.fullmatch(r'[A-Za-z0-9.\-\[\]:]{0,260}', vps) else '',
            'lan': lan_of(tuned.get('lan')), 'password_at': at if type(at) is int and 0 <= at < 2 ** 40 else 0}


def lan_of(value):
    """The addresses of a gateway in its own LAN, from version 118. The first one is that of its way to the Internet."""
    try:
        found = [ipaddress.IPv4Interface(v) for v in value[:8]] if isinstance(value, list) else []
    except (ValueError, TypeError):
        return []
    return [str(a) for a in found if 8 <= a.network.prefixlen <= 30 and not a.is_loopback and not a.is_link_local and not a.is_multicast and a not in NETWORK]


def changed(before, now):
    said = []
    if now['keepalive'] is not None and before.get('keepalive') not in (None, now['keepalive']):
        said.append('keepalive tới thiết bị đổi từ %d sang %d giây' % (before['keepalive'], now['keepalive']))
    if now['vps'] and before.get('vps') not in (None, '', now['vps']):
        said.append('địa chỉ VPS đổi từ %s sang %s' % (before['vps'], now['vps']))
    if now['password_at'] > (before.get('password_at') or 0):
        said.append('mật khẩu trang agent đã được đổi')
    if before.get('otp') != now['otp']:
        said.append('đăng nhập hai lớp đã %s' % ('bật' if now['otp'] else 'tắt'))
    if before.get('rdp') != now['rdp']:
        said.append('đã cho phép Remote Desktop từ VPN, port %d' % now['rdp'] if now['rdp'] else 'đã tắt Remote Desktop')
    return said


def said():
    """{public key: what each agent has set}"""
    with closing(db_readonly()) as con:
        return {key: json.loads(text) for key, text in con.execute('SELECT public_key,said FROM agent_settings')} if 'agent_settings' in tables(con) else {}


def remote_desktop():
    """{public key: port} of the Windows computers whose users allow Remote Desktop."""
    with closing(db_readonly()) as con:
        return dict(con.execute('SELECT public_key,port FROM agent_rdp WHERE port>0')) if 'agent_rdp' in tables(con) else {}


def waiting(data, now=time.time):
    """Open requests, for the page."""
    with closing(db_readonly()) as con:
        rows = {r[0]: r[1:] for r in con.execute('SELECT public_key,id,code,at FROM agent_help WHERE refused=0')} if 'agent_help' in tables(con) else {}
    if not rows:
        return []
    names = {m['public_key']: m for m in peer_issue.listed() + peer_issue.gateways(data)}
    return [{'wg_ip': names[key]['wg_ip'], 'public_key': key, 'label': names[key].get('label') or '', 'code': code} for key, (_, code, at) in rows.items() if key in names and now() - at < HOUR]


def pages(data):
    """Whether codes are asked for on every agent, and who does. None: that agent has not said it, so it is older or away."""
    with closing(db_readonly()) as con:
        known = {k: bool(v) for k, v in con.execute('SELECT public_key,otp FROM agent_pages')} if 'agent_pages' in tables(con) else {}
    machines = peer_issue.gateways(data) + [p for p in peer_issue.listed() if p.get('managed')]
    return {'on': data.get('agent_otp') is True, 'machines': [{'wg_ip': m['wg_ip'], 'public_key': m['public_key'], 'label': m.get('label') or '', 'otp': known.get(m['public_key'])} for m in machines]}


def off():
    return {'id': secrets.token_hex(8), 'at': int(time.time())}


def choose(data, action, ip='', key=''):
    """(changed settings, line for the journal). `off` for all and `reset` for one machine reach agents that are away now
    when they come back."""
    if action == 'reset':
        machine = next((m for m in pages(data)['machines'] if m['public_key'] == key and m['wg_ip'] == ip), None)
        if machine is None:
            raise Invalid('Máy này không có trang agent, hoặc không còn trong danh sách. Hãy tải lại trang.')
        return dict(data, agent_otp_resets={**data.get('agent_otp_resets', {}), key: off()}), 'Đã yêu cầu đặt lại OTP trên agent %s' % (machine['label'] or ip)
    data = {k: v for k, v in data.items() if k not in ('agent_otp', 'agent_otp_off')}
    if action == 'require':
        return dict(data, agent_otp=True), 'Đã yêu cầu đăng nhập hai lớp cho mọi agent'
    if action == 'free':
        return data, 'Đã thôi yêu cầu đăng nhập hai lớp cho agent'
    if action == 'off':
        return dict({k: v for k, v in data.items() if k != 'agent_otp_resets'}, agent_otp_off=off()), 'Đã yêu cầu tắt đăng nhập hai lớp trên mọi agent'
    raise Invalid('Yêu cầu không hợp lệ.')


def policy(data, key):
    """What the list or the configuration of this machine carries about its sign-in."""
    last = max((o for o in (data.get('agent_otp_off'), data.get('agent_otp_resets', {}).get(key)) if o), key=lambda o: o['at'], default=None)
    return {'need_otp': data.get('agent_otp') is True, **({'otp_off': last} if last else {})}


def refuse(key):
    with closing(db()) as con, con:
        if 'agent_help' in tables(con):
            con.execute('UPDATE agent_help SET refused=1 WHERE public_key=?', (key,))


def reset(data, ip, key):
    """(password, name of the machine) for a gateway or a computer that is only a client."""
    gateway = next((g for g in peer_issue.gateways(data) if g['public_key'] == key and g['wg_ip'] == ip), None)
    if gateway:
        if version.number(gateway.get('version')) < SINCE:
            raise Invalid('Agent của máy này cần bản %d trở lên.' % SINCE)
        secret, name = gateway_keys.own(key), gateway['label'] or ip
    else:
        device = next((p for p in peer_issue.listed() if p['public_key'] == key and p['wg_ip'] == ip and p.get('managed')), None)
        if device is None:
            raise Invalid('Máy này không có trang agent, hoặc không còn trong danh sách. Hãy tải lại trang.')
        secret, name = gateway_keys.client_key(key), device.get('label') or ip
    password, identifier = new_password(), secrets.token_hex(8)
    text = json.dumps({'salt': password[1], 'hash': password[2]}).encode()
    with closing(db()) as con, con:
        con.execute(TABLE)
        con.execute('INSERT OR REPLACE INTO agent_password_orders VALUES(?,?,?,?,0)', (key, identifier, pairing_crypto.wrap(secret, 'agent-password:' + identifier, text), int(time.time())))
    return {'password': password[0], 'id': identifier}, name


def state(key, identifier, now=time.time):
    with closing(db_readonly()) as con:
        row = 'agent_password_orders' in tables(con) and con.execute('SELECT id,at,done FROM agent_password_orders WHERE public_key=?', (key,)).fetchone()
    if not row or row[0] != identifier:
        return 'replaced'
    return 'done' if row[2] else 'waiting' if now() - row[1] <= VALID else 'late'
