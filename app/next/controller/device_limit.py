"""A last day for a device, for example one that was lent to a guest. Afterwards it is locked like by hand:
address, permissions and configuration stay, and another day lets it in again."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import time

from modules.gateway_db import db, db_readonly
import peer_issue
from peer_removal import tables
from settings import Invalid

TABLE = 'CREATE TABLE IF NOT EXISTS device_limits (public_key TEXT PRIMARY KEY, until INTEGER NOT NULL)'
ZONE = timezone(timedelta(hours=7))  # Of the log.


def limits(con):
    return dict(con.execute('SELECT public_key,until FROM device_limits')) if 'device_limits' in tables(con) else {}


def view():
    with closing(db_readonly()) as con:
        return limits(con)


def end_of(text):
    """The end of that day."""
    try:
        day = datetime.strptime(str(text), '%Y-%m-%d').replace(tzinfo=ZONE)
        until = int((day + timedelta(days=1)).timestamp())
    except (ValueError, OverflowError):
        raise Invalid('Ngày hết hạn không hợp lệ.') from None
    if not time.time() < until < time.time() + 3660 * 86400:
        raise Invalid('Ngày hết hạn phải từ hôm nay trở đi.')
    return until


def choose(data, ip, key, last):
    """Set the last day, or take it away with ''. Returns (end or 0, whether the device was let in again)."""
    until = end_of(last) if last else 0
    with closing(db()) as con:
        con.execute(TABLE)
        con.commit()
        row = con.execute('SELECT kind FROM issued_peers WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone() if 'issued_peers' in tables(con) else None
        if not row or row[0] != 'client':
            raise Invalid('Chỉ đặt được hạn dùng cho thiết bị do trang này cấp.')
        locked = limits(con).get(key, float('inf')) <= time.time() and key in peer_issue.paused(con)
    if locked:
        peer_issue.pause(data, ip, key, False)  # First: when its address was taken meanwhile, everything stays.
    with closing(db()) as con, con:
        if until:
            con.execute('INSERT OR REPLACE INTO device_limits VALUES(?,?)', (key, until))
        else:
            con.execute('DELETE FROM device_limits WHERE public_key=?', (key,))
    return until, locked


def enforce(data):
    """Lock the devices whose last day is over. Returns their addresses."""
    with closing(db_readonly()) as con:
        over = {k for k, until in limits(con).items() if until <= time.time()} - peer_issue.paused(con)
        rows = [r for r in peer_issue.rows(con) if r['public_key'] in over and r['kind'] == 'client']
    for row in rows:
        peer_issue.pause(data, row['wg_ip'], row['public_key'], True)
    return [r['wg_ip'] for r in rows]


def forgive(key):
    """Let in by hand after its last day: no limit any more, else it would be locked again at once."""
    with closing(db()) as con, con:
        if 'device_limits' in tables(con):
            con.execute('DELETE FROM device_limits WHERE public_key=? AND until<=?', (key, int(time.time())))
