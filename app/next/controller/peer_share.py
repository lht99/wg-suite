"""Links that show one device's configuration to somebody without an account.

The link holds a random 256-bit token after the '#', which browsers do not send to servers, so it
is not in the log of a proxy and a link preview in a chat does not open it. Only a hash of the
token is stored. A device has one link at a time; a new one replaces it.
"""
from contextlib import closing
import hashlib
import secrets
import time

from modules.gateway_db import db, db_readonly
import peer_issue
from peer_removal import tables
from settings import Invalid

TABLE = '''CREATE TABLE IF NOT EXISTS peer_shares (public_key TEXT PRIMARY KEY, token TEXT NOT NULL UNIQUE,
  expires INTEGER NOT NULL, once INTEGER NOT NULL)'''
HOURS = (1, 24, 168)
GONE = 'Link không đúng, đã hết hạn hoặc đã bị thu hồi. Hãy xin người gửi link mới.'


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create(ip, key, hours, once):
    if hours not in HOURS:
        raise Invalid('Thời hạn link không hợp lệ.')
    if not peer_issue.stored(ip, key)[0]:  # Also refuses a device whose configuration is not kept here.
        raise Invalid('Máy này tự nhận config từ VPS nên không có link để chia sẻ.')
    token, expires = secrets.token_urlsafe(32), int(time.time()) + hours * 3600
    with closing(db()) as con, con:
        con.execute(TABLE)
        con.execute('DELETE FROM peer_shares WHERE expires<?', (int(time.time()),))
        con.execute('INSERT OR REPLACE INTO peer_shares VALUES(?,?,?,?)', (key, digest(token), expires, int(once)))
    return token, expires


def revoke(key):
    with closing(db()) as con, con:
        if 'peer_shares' in tables(con):
            con.execute('DELETE FROM peer_shares WHERE public_key=?', (key,))


def active():
    """{public key: {'expires', 'once'}}"""
    with closing(db_readonly()) as con:
        if 'peer_shares' not in tables(con):
            return {}
        return {r[0]: {'expires': r[1], 'once': bool(r[2])} for r in con.execute(
            'SELECT public_key,expires,once FROM peer_shares WHERE expires>?', (int(time.time()),))}


def read(data, token, show):
    """What a link shows. Without `show` only whether it works, so that a one-time link is not used up."""
    if not isinstance(token, str) or not 40 <= len(token) <= 60 or not token.isascii():
        raise Invalid(GONE)
    with closing(db()) as con:
        if 'peer_shares' not in tables(con):
            raise Invalid(GONE)
        con.execute('BEGIN IMMEDIATE')  # Two people cannot both use a one-time link.
        try:
            row = con.execute('SELECT p.wg_ip,s.public_key,s.expires,s.once FROM peer_shares s JOIN issued_peers p '
                              'ON p.public_key=s.public_key WHERE s.token=? AND s.expires>?', (digest(token), int(time.time()))).fetchone()
            if row is None or row[1] in peer_issue.paused(con):
                raise Invalid(GONE)
            answer = {'expires': row[2], 'once': bool(row[3])}
            if show:
                found = peer_issue.show(data, row[0], row[1])
                answer.update({k: found[k] for k in ('wg_ip', 'label', 'config', 'file', 'gateway', 'gateways', 'missing', 'qr')})
                if row[3]:
                    con.execute('DELETE FROM peer_shares WHERE public_key=?', (row[1],))
            con.commit()
        except BaseException:
            con.rollback()
            raise
    return answer
