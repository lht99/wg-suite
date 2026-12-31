"""Local exit selection. Only Controller-authorized peers may carry the default route."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import os
import re
import socket
import subprocess
import time

CHECK_FAILURES = 3
PROBE_IPS = ('1.1.1.1', '8.8.8.8')
MAX_AGE = 150
MAX_BACKUPS = 8


def ping_ms(ip):
    args = ['ping', '-n', '1', '-w', '800', ip] if os.name == 'nt' else ['ping', '-n', '-c', '1', '-W', '1', ip]
    try:
        result = subprocess.run(args, capture_output=True, timeout=2)
        match = re.search(rb'([=<])\s*(\d+(?:[.,]\d+)?)\s*ms', result.stdout, re.I)
        if result.returncode == 0 and match:
            return 0.5 if match[1] == b'<' else float(match[2].replace(b',', b'.'))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def allowed(base):
    if not base.get('failover'):
        return []
    ips = set(base.get('backup_exits', [])[:MAX_BACKUPS])
    return [p for p in base['peers'] if p['wg_ip'] in ips and not p.get('internet')]


def set_allowed(client, key, nets):
    subprocess.run(['wg', 'set', client.label, 'peer', key, 'allowed-ips', ','.join(nets)],
                   capture_output=True, timeout=10, check=True)


def counters(client, key):
    output = subprocess.run(['wg', 'show', client.label, 'transfer'], capture_output=True,
                            text=True, timeout=5, check=True).stdout
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == key:
            return int(fields[1]), int(fields[2])
    return 0, 0


def restore(client):
    key = client.data.get('probe_restore')
    if not key:
        return True
    peer = next((p for p in client.data['config']['peers'] if p['public_key'] == key), None)
    if peer is not None:
        set_allowed(client, key, peer['allowed_ips'])
    client.save(probe_restore=None)
    return True


def internet(client, peer, current):
    """Test via this peer, using temporary cryptokey routes for the two probe IPs only.

    The OS tunnel route already carries the default. No OS route or firewall is changed.
    A durable marker permits restoration after an interrupted probe.
    """
    with client.lock:
        restore(client)
        peers = client.data['config']['peers']
        live = next((p for p in peers if p['public_key'] == peer['public_key']), None)
        if live is None:
            return False
        key = peer['public_key']
        change = key != current
        probes = [ip + '/32' for ip in PROBE_IPS]
        if change and any(net.prefixlen and ipaddress.ip_address(ip) in net
                          for p in peers for n in p['allowed_ips']
                          for net in [ipaddress.ip_network(n)] if net.version == 4 for ip in PROBE_IPS):
            return False  # Never take an explicit route away from another peer.
        if change:
            client.save(probe_restore=key)
        try:
            if change:
                set_allowed(client, key, live['allowed_ips'] + probes)
            before = counters(client, key)
            for ip in PROBE_IPS:
                try:
                    with socket.create_connection((ip, 443), timeout=1.5,
                                                  source_address=(client.base['address'], 0)):
                        after = counters(client, key)
                        return after[0] > before[0] and after[1] > before[1]
                except OSError:
                    continue
            return False
        finally:
            if change:
                restore(client)


def best(client, seen, current):
    candidates = [p for p in allowed(client.base) if p['public_key'] != current]
    if not candidates:
        return None, None
    with ThreadPoolExecutor(max_workers=min(MAX_BACKUPS, len(candidates))) as pool:
        latencies = list(pool.map(lambda p: ping_ms(p['wg_ip']), candidates))
    ranked = []
    for peer, ms in zip(candidates, latencies):
        stamp = seen.get(peer['public_key'], {}).get('latest_handshake') or 0
        if ms is not None and stamp and 0 <= time.time() - stamp <= MAX_AGE:
            ranked.append((ms, peer['wg_ip'], peer))
    # Stable tie-breaking avoids switching between equally fast peers.
    for ms, _, peer in sorted(ranked, key=lambda item: (item[0], item[1])):
        if internet(client, peer, current):
            return peer, ms
    return None, None


def decide(client, rx, grew, moment, seen, primary, back_stable, dwell):
    """Require consecutive failures and stable primary recovery; keep a healthy backup."""
    state = getattr(client, '_exit_checks', None)
    if state is None:
        state = client._exit_checks = {'bad': 0, 'good_since': None, 'next_try': 0}
    key = primary['public_key']
    current = getattr(client, 'exit_key', None) if client.failover else key
    if client.failover and not current:
        current = client.data.get('vps')
    stamp = seen.get(key, {}).get('latest_handshake') or 0
    fresh = bool(stamp and 0 <= time.time() - stamp <= MAX_AGE)
    reachable = fresh and ping_ms(primary['wg_ip']) is not None
    direct_ok = reachable and internet(client, primary, current)
    reason = ('gateway chính chưa bắt tay hoặc bắt tay quá cũ' if not fresh else
              'gateway chính không trả lời ping' if not reachable else 'gateway chính mất Internet')
    settled = moment - client.failover_at >= dwell
    if not client.failover:
        state['bad'] = 0 if direct_ok else state['bad'] + 1
        if state['bad'] >= CHECK_FAILURES and settled:
            target, ms = best(client, seen, current)
            client.flip(True, target or primary, reason, moment,
                        target=target, ms=ms)
            state['bad'] = 0
        return
    if direct_ok:
        if state['good_since'] is None:
            state['good_since'] = moment
        if moment - state['good_since'] >= back_stable and settled:
            client.flip(False, primary, '', moment)
            state['good_since'], state['bad'] = None, 0
            return
    else:
        state['good_since'] = None
    backups = {p['public_key']: p for p in allowed(client.base)}
    active = backups.get(current)
    if active:
        age = seen.get(current, {}).get('latest_handshake') or 0
        healthy = bool(age and 0 <= time.time() - age <= MAX_AGE and ping_ms(active['wg_ip']) is not None
                       and internet(client, active, current))
        state['bad'] = 0 if healthy else state['bad'] + 1
        if state['bad'] >= CHECK_FAILURES and settled:
            target, ms = best(client, seen, current)
            if target and target['public_key'] == current:
                target, ms = None, None
            client.flip(True, active, 'gateway dự phòng mất kết nối hoặc Internet', moment, target=target, ms=ms)
            state['bad'] = 0
    elif current != client.data.get('vps'):
        # Permission was revoked while the fallback was active.
        client.flip(True, primary, 'quyền gateway dự phòng đã thay đổi', moment, target=None)
    else:
        state['bad'] = 0
        if settled and moment >= state['next_try']:
            state['next_try'] = moment + 30
            target, ms = best(client, seen, current)
            if target:
                client.flip(True, primary, 'gateway dự phòng đã dùng được', moment, target=target, ms=ms)
