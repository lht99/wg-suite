"""How much each machine sent and received per day.

WireGuard only has counters since the interface started. Here the differences are added up: the counters of this VPS,
and the ones that gateways report, because devices reach a gateway directly without passing here. The result lives in a
file of its own, so that it neither wakes the agents nor grows the backups. Days follow the clock of the log.
"""
from contextlib import closing
import json
import sqlite3
import threading
import time

import suite
from modules.gateway_db import db_readonly
from wgenv import DATA, RUNTIME

FILE = DATA / 'traffic.db'
WATCHED = 'traffic-watched'
FLUSH, KEEP, SHOWN = 60, 180, 30  # Seconds, days, days.
DAY = 86400


def day(now=None):
    return int((time.time() if now is None else now) + 7 * 3600) // DAY


def connect():
    con = sqlite3.connect(FILE, timeout=10)
    con.execute('CREATE TABLE IF NOT EXISTS traffic (day INTEGER NOT NULL, public_key TEXT NOT NULL, down INTEGER NOT NULL, up INTEGER NOT NULL, PRIMARY KEY(day,public_key))')
    return con


class Meter:
    """`add` takes {name: (received, sent)} as the VPS or a gateway counted them; what they received, the machine sent."""
    def __init__(self, clock=time.monotonic):
        self.clock, self.lock, self.before, self.sums, self.written = clock, threading.Lock(), {}, {}, clock()

    def add(self, source, counters, keys=None):
        """`keys` translates names into public keys, and is only asked when something is written."""
        with self.lock:
            for name, (received, sent) in counters.items():
                old = self.before.get((source, name))
                self.before[source, name] = received, sent
                if old is None:
                    continue  # What came before was counted already, or nobody knows when it was.
                if received < old[0] or sent < old[1]:
                    old = 0, 0  # The interface or the peer started again.
                if (received, sent) != old:
                    down, up = self.sums.get((day(), name), (0, 0))
                    self.sums[day(), name] = down + sent - old[1], up + received - old[0]
            if not self.sums or self.clock() - self.written < FLUSH:
                return
            self.written, sums, self.sums = self.clock(), self.sums, {}
        names = keys() if keys else None
        rows = [(when, names.get(name) if keys else name, down, up) for (when, name), (down, up) in sums.items()]
        with closing(connect()) as con, con:
            con.executemany('INSERT INTO traffic VALUES(?,?,?,?) ON CONFLICT(day,public_key) DO UPDATE SET down=down+excluded.down,up=up+excluded.up', [r for r in rows if r[1]])
            con.execute('DELETE FROM traffic WHERE day<?', (day() - KEEP,))


METER = Meter()


def owners():
    with closing(db_readonly()) as con:
        return dict(con.execute('SELECT wg_ip,public_key FROM gateways'))


def reported(gateway, peers):
    """The report of one gateway. A problem here must not cost the report."""
    try:
        METER.add(gateway, {p['wg_ip']: (p['rx_bytes'], p['tx_bytes']) for p in peers if 'rx_bytes' in p}, owners)
    except (OSError, sqlite3.Error) as exc:
        print('TRAFFIC ERROR', type(exc).__name__, flush=True)


def at_gateways(now=None):
    """{gateway: {device: [received, sent, received per second, sent per second]}} from the last report of every gateway.
    Devices reach a gateway directly, so the counters of this VPS know nothing of it."""
    try:
        reports = json.loads(suite.read_text(DATA / 'controller-agent-acks.json'))['reports']
    except (OSError, ValueError, KeyError):
        return {}
    now = time.time() if now is None else now
    def rates(p, report):
        rx, tx = ((p.get('rx_speed') or 0, p.get('tx_speed') or 0)
                  if 0 <= now - report.get('peer_reported_at', 0) <= 10 else (0, 0))
        return rx, tx, rx > 0 and tx > 0
    return {gateway: {p['wg_ip']: [p['rx_bytes'], p['tx_bytes'], *rates(p, r)]
                      for p in r['peers'] if 'rx_bytes' in p} for gateway, r in reports.items() if r.get('peers')}


def watched(counted):
    """What the page shows. The mark makes the gateways report every second instead of every two."""
    try:
        (RUNTIME / WATCHED).touch()
    except OSError:
        pass
    return {'vps': counted, 'gateways': at_gateways()}


def somebody_looks():
    try:
        return 0 <= time.time() - (RUNTIME / WATCHED).stat().st_mtime <= 5
    except OSError:
        return False


def view():
    """{'first': the first of the last days in seconds, 'days': how many, 'machines': {public key: {'down': [...], 'up': [...]}}}"""
    first, machines = day() - SHOWN + 1, {}
    if FILE.is_file():
        with closing(connect()) as con:
            for when, key, down, up in con.execute('SELECT day,public_key,down,up FROM traffic WHERE day>=?', (first,)):
                row = machines.setdefault(key, {'down': [0] * SHOWN, 'up': [0] * SHOWN})
                if when - first < SHOWN:
                    row['down'][when - first], row['up'][when - first] = down, up
    return {'first': first * DAY, 'days': SHOWN, 'machines': machines}
