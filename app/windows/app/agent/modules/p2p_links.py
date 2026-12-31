"""Bounded, asynchronous sampling of direct WireGuard peers for relay selection."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import secrets
import threading
import time

import peer_checks
from modules.wg_dump import dump

LOCK = threading.Lock()
SAMPLES = {}
INTERVAL, HEARTBEAT, MAX_AGE = 15, 90, 180


def direct(live, network, now):
    """A unique tunnel /32 identifies a direct WireGuard peer."""
    found = []
    for peer in live.values():
        stamp = peer.get('latest_handshake') or 0
        if not 0 <= now - stamp <= 150 or not stamp:
            continue
        addresses = set()
        for raw in peer.get('allowed_ips', '').split(','):
            try:
                net = ipaddress.ip_network(raw)
                if net.version == 4 and net.prefixlen == 32 and net.network_address in network:
                    addresses.add(str(net.network_address))
            except ValueError:
                continue
        if len(addresses) == 1:
            found.append((addresses.pop(), stamp))
    return sorted(set(found))


def sample(interface, network, state):
    try:
        peers = direct(dump(interface), ipaddress.ip_network(network), int(time.time()))
        with LOCK:
            cursor = state['cursor'] % max(1, len(peers))
        batch = (peers + peers)[cursor:cursor + min(8, len(peers))]
        def measure(item):
            ip, stamp = item
            result = peer_checks.ping(ip)
            times = result.get('times') or []
            return ip, {'ip': ip, 'handshake': stamp, 'measured': int(time.time()),
                        'ms': round(sum(times) / len(times), 1) if times else None,
                        'state': 'ok' if times else 'unreachable'}
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = dict(pool.map(measure, batch))
        with LOCK:
            now = int(time.time())
            rows = {ip: row for ip, row in state['rows'].items()
                    if now - row['measured'] <= MAX_AGE and any(ip == p[0] for p in peers)}
            rows.update(results)
            state.update(rows=rows, cursor=cursor + len(batch))
    except (OSError, ValueError, TypeError, __import__('subprocess').SubprocessError):
        pass


def report(interface, network, identity):
    now = int(time.time())
    with LOCK:
        state = SAMPLES.setdefault(identity, {'rows': {}, 'cursor': 0, 'started': 0,
                                               'worker': None, 'sent': 0, 'baseline': {}, 'pending': None})
        worker = state['worker']
        if now - state['started'] >= INTERVAL and not (worker and worker.is_alive()):
            worker = threading.Thread(target=sample, args=(interface, network, state), daemon=True)
            state.update(worker=worker, started=now)
            worker.start()
        rows = sorted((r for r in state['rows'].values()
                       if now - r['measured'] <= MAX_AGE and 0 <= now - r['handshake'] <= 150),
                      key=lambda r: r['ip'])[:64]
        current = {r['ip']: r for r in rows}
        old = state['baseline']
        changed = current.keys() != old.keys() or any(
            r['state'] != old[ip]['state'] or r['handshake'] != old[ip]['handshake'] or
            (r['ms'] is not None and abs(r['ms'] - (old[ip]['ms'] or 0)) >= max(5, (old[ip]['ms'] or 0) * .2))
            for ip, r in current.items() if ip in old)
        if state['pending'] is None and (changed or now - state['sent'] >= HEARTBEAT):
            state['pending'] = {'id': secrets.token_hex(16), 'at': now, 'rows': rows, 'baseline': current}
        pending = state['pending']
        if pending:
            if now - pending['at'] > 120:
                state['pending'] = None
            else:
                return {'p2p_v': 1, 'p2p_report': {k: pending[k] for k in ('id', 'at', 'rows')}}
        return {'p2p_v': 1}


def ack(identity, ident):
    with LOCK:
        state = SAMPLES.get(identity)
        pending = state and state['pending']
        if pending and ident == pending['id']:
            state.update(sent=int(time.time()), baseline=pending['baseline'], pending=None)
