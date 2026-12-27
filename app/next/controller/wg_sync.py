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
import shared_config
import traffic
from peer_registry_apply_v2 import apply
from runtime_collector import atomic_json, collect
from wgenv import INTERFACE, NETWORK, RUNTIME, STATE
import wg_tunnel

LOOK_EVERY, COUNTERS_EVERY, HOT, SYNC_EVERY = 0.5, 2, 3, 10  # Seconds.
CLASH = 'Public key hoặc IP đã đổi, đang chờ bạn xác nhận ở mục Gateway (các máy khác vẫn đồng bộ): '


def reason(exc):
    text = str(exc)
    if isinstance(exc, (OSError, subprocess.SubprocessError)):
        return 'Không đọc được %s. Interface có đang bật không?' % INTERFACE
    if text.startswith('Empty'):
        return 'Chưa có peer nào trên %s trong dải IP đã chọn.' % INTERFACE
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


def shared(keys):
    """{public key: address} of machines whose configuration seems to be used twice."""
    try:
        return {key: ip for ip, key in traffic.owners().items() if key in keys} if keys else {}
    except sqlite3.Error:
        return {}


def endpoints():
    return subprocess.run(['wg', 'show', INTERFACE, 'endpoints'], capture_output=True, text=True, timeout=8, check=True).stdout


def once():
    try:
        result = apply()
        clash = result['conflicts']
        status = {'ok': not clash, 'message': CLASH + ', '.join(clash) if clash else '', 'live': result['live'], 'skipped': result['skipped']}
        if any(v for k, v in result.items() if k not in ('status', 'live', 'skipped', 'conflicts')):
            log('REGISTRY', result)
    except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        status = {'ok': False, 'message': reason(exc), 'live': None, 'skipped': None}
    return dict(status, version=1, updated_at=int(time.time()))


if __name__ == '__main__':
    init_db()
    RUNTIME.mkdir(parents=True, exist_ok=True)
    log('WG SYNC START', INTERFACE)
    last, read, hot, message, seen, twins = float('-inf'), float('-inf'), float('-inf'), None, None, shared_config.Watch()
    while True:
        now, news, view = time.monotonic(), False, None
        try:
            # One cheap question often: a client that just came back needs its new address at the agents now.
            view = endpoints()
            news, seen = view != seen, view
        except (OSError, subprocess.SubprocessError):
            pass  # The registry status below names the reason.
        if news:
            twins.look(shared_config.parse(view), now)
            hot = now + HOT  # Its handshake may complete a moment after its address is known.
        if news or now - read >= COUNTERS_EVERY:
            read = now
            try:
                counted = collect(endpoints=view)
                atomic_json(RUNTIME / 'wg-runtime-status.json', counted)
                traffic.METER.add('vps', {p['wg_ip']: (p['rx_bytes'], p['tx_bytes']) for p in counted['peers']}, traffic.owners)
            except (OSError, subprocess.SubprocessError, ValueError, sqlite3.Error):
                pass
        due = now - last >= SYNC_EVERY
        if due:
            put_back()
        if due or now <= hot:
            status = dict(once(), shared=shared(twins.found(now)))
            last = now if due else last
            if status['message'] != message:
                message = status['message']
                log('WG SYNC', message or 'OK')
            try:
                atomic_json(RUNTIME / 'wg-sync-status.json', status)
            except OSError as exc:
                log('STATUS WRITE ERROR', type(exc).__name__)
        time.sleep(LOOK_EVERY)
