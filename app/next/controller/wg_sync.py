"""Read the chosen interface: peers into the database, counters for the web page.

Puts back only what the web page itself made: its own interface after a reboot and the peers
it gave out. Never changes anything else in WireGuard, NAT or routes.
"""
import sqlite3
import subprocess
import time

from logger import log
from modules.gateway_db import init_db
import peer_issue
from peer_registry_apply_v2 import apply
from runtime_collector import atomic_json, collect
from wgenv import INTERFACE, NETWORK, RUNTIME, STATE
import wg_tunnel

LOOK_EVERY, COUNTERS_EVERY, HOT, SYNC_EVERY = 0.5, 2, 3, 10  # Seconds.


def reason(exc):
    text = str(exc)
    if isinstance(exc, (OSError, subprocess.SubprocessError)):
        return 'Không đọc được %s. Interface có đang bật không?' % INTERFACE
    if text.startswith('Empty'):
        return 'Chưa có peer nào trên %s trong dải IP đã chọn.' % INTERFACE
    if any(word in text for word in ('conflict', 'reassignment')):
        return 'Public key hoặc IP của một peer đã đổi: ' + text.rpartition(' ')[2]
    return 'Lỗi %s' % type(exc).__name__


def put_back(said=set()):
    """A problem here must not stop reading the interface."""
    try:
        for name in wg_tunnel.restore(STATE):
            log('INTERFACE RESTORED', name)
        for ip in peer_issue.keep(INTERFACE, NETWORK):
            if ip not in said:
                said.add(ip)
                log('PEER NOT RESTORED', ip, 'another peer has this address')
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as exc:
        if str(exc) not in said:
            said.add(str(exc))
            log('RESTORE ERROR', str(exc) if isinstance(exc, wg_tunnel.Failed) else type(exc).__name__)


def endpoints():
    return subprocess.run(['wg', 'show', INTERFACE, 'endpoints'], capture_output=True, text=True, timeout=8, check=True).stdout


def once():
    try:
        result = apply()
        status = {'ok': True, 'message': '', 'live': result['live'], 'skipped': result['skipped']}
        if any(v for k, v in result.items() if k not in ('status', 'live', 'skipped')):
            log('REGISTRY', result)
    except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        status = {'ok': False, 'message': reason(exc), 'live': None, 'skipped': None}
    return dict(status, version=1, updated_at=int(time.time()))


if __name__ == '__main__':
    init_db()
    RUNTIME.mkdir(parents=True, exist_ok=True)
    log('WG SYNC START', INTERFACE)
    last, read, hot, message, seen = float('-inf'), float('-inf'), float('-inf'), None, None
    while True:
        now, news, view = time.monotonic(), False, None
        try:
            # One cheap question often: a client that just came back needs its new address at the agents now.
            view = endpoints()
            news, seen = view != seen, view
        except (OSError, subprocess.SubprocessError):
            pass  # The registry status below names the reason.
        if news:
            hot = now + HOT  # Its handshake may complete a moment after its address is known.
        if news or now - read >= COUNTERS_EVERY:
            read = now
            try:
                atomic_json(RUNTIME / 'wg-runtime-status.json', collect(endpoints=view))
            except (OSError, subprocess.SubprocessError, ValueError):
                pass
        due = now - last >= SYNC_EVERY
        if due:
            put_back()
        if due or now <= hot:
            status = once()
            last = now if due else last
            if status['message'] != message:
                message = status['message']
                log('WG SYNC', message or 'OK')
            try:
                atomic_json(RUNTIME / 'wg-sync-status.json', status)
            except OSError as exc:
                log('STATUS WRITE ERROR', type(exc).__name__)
        time.sleep(LOOK_EVERY)
