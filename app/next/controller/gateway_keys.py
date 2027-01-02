"""A key of its own for every gateway, instead of the registration key that all of them share.

It is made from the registration key and the public key of the machine, so nothing has to be stored, and it is good for
that machine only. The registration key itself stays on this VPS. Three states in settings.json, `own_keys`:
'' as before 113, 'moving' agents get their own key when they sign in and the shared one still works, 'only' the shared one is refused.
"""
from contextlib import closing
import hashlib
import hmac
import os
import sqlite3
import time

import pairing_crypto
import peer_issue
from modules.gateway_db import db, db_readonly
from peer_removal import tables
import settings
from settings import Invalid
import version

TABLE = 'CREATE TABLE IF NOT EXISTS gateway_keys (public_key TEXT PRIMARY KEY, own INTEGER NOT NULL, seen INTEGER NOT NULL)'
STATES, SINCE = ('', 'moving', 'only'), 113


def shared():
    """The registration key. The process that talks to agents has it in its environment, the web page only in the settings."""
    key = os.environ.get('WG_AGENT_REGISTRATION_KEY') or (settings.read('settings.json') or {}).get('key') or ''
    if len(key) < 32:
        raise ValueError('registration disabled')
    return key


def own(public):
    return hmac.new(shared().encode(), ('wg-gateway:' + public).encode(), hashlib.sha256).hexdigest()


def client_key(public):
    """Of a computer that is only a client."""
    return hmac.new(shared().encode(), ('wg-client:' + public).encode(), hashlib.sha256).hexdigest()


def state():
    value = (settings.read('settings.json') or {}).get('own_keys', '')
    return value if value in STATES else ''


def secrets_of(public):
    """The keys that may sign for this machine. The first is its own."""
    return ([own(public)] if isinstance(public, str) and 0 < len(public) <= 64 else []) + ([] if state() == 'only' else [shared()])


def for_new(public):
    """What a machine gets with its approval."""
    return own(public) if state() else shared()


def handed(public, nonce):
    """The machine's own key for an agent that signed with the shared one and asked for it, or None."""
    return pairing_crypto.wrap(shared(), 'own-key:' + nonce, own(public).encode()) if state() else None


def used(public, with_own):
    """Remember which key a machine signs with. Written only when it changed."""
    try:
        with closing(db()) as con, con:
            con.execute(TABLE)
            row = con.execute('SELECT own FROM gateway_keys WHERE public_key=?', (public,)).fetchone()
            if row is None or bool(row[0]) != with_own:
                con.execute('INSERT OR REPLACE INTO gateway_keys VALUES(?,?,?)', (public, int(with_own), int(time.time())))
    except sqlite3.Error as exc:
        print('GATEWAY KEY ERROR', type(exc).__name__, flush=True)


def view(data):
    with closing(db_readonly()) as con:
        known = dict(con.execute('SELECT public_key,own FROM gateway_keys')) if 'gateway_keys' in tables(con) else {}
    machines = [{'wg_ip': g['wg_ip'], 'label': g['label'] or g['machine'] or 'Gateway', 'own': bool(known.get(g['public_key'])),
                 'old': 0 < version.number(g['version']) < SINCE} for g in peer_issue.gateways(data)]
    ready = all(m['own'] for m in machines)
    state = data.get('own_keys', '')
    return {'state': state, 'machines': machines, 'ready': ready,
            'suggested': 'only' if ready and state == 'moving' else None,
            'warning': 'Còn máy dùng khóa chung; chưa được chuyển sang only.' if not ready and state != 'only' else ''}


def choose(data, wanted):
    """The changed settings."""
    if wanted not in STATES:
        raise Invalid('Yêu cầu không hợp lệ.')
    now = view(data)
    if wanted == 'only' and not now['ready']:
        raise Invalid('Chưa ngừng nhận khóa chung được. Còn dùng khóa chung: %s.' % ', '.join(m['label'] for m in now['machines'] if not m['own']))
    if wanted == '' and any(m['own'] for m in now['machines']):
        raise Invalid('Đã có gateway dùng khóa riêng nên không quay lại được.')
    return dict(data, own_keys=wanted)
