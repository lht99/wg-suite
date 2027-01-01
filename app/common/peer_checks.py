"""Single-target diagnostics. These never join a peer Ping round."""
from concurrent.futures import ThreadPoolExecutor
import hmac
import ipaddress
import os
import re
import shutil
import subprocess
import threading
import time

import route_probe
from flow import note_link

LIMIT = 12
HOPS = 20


def literal(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-fA-F:.]{2,45}', value):
        raise ValueError
    ip = ipaddress.ip_address(value)
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local or getattr(ip, 'ipv4_mapped', None):
        raise ValueError
    return str(ip)


def destination(value, allowed):
    target = literal(value)
    if target not in allowed and not ipaddress.ip_address(target).is_global:
        raise ValueError
    return target


def parse(text, target):
    hops = []
    for line in text.splitlines():
        match = re.match(r'^\s*(\d{1,2})\s+(.+)', line)
        if not match:
            continue
        n, rest = int(match[1]), match[2]
        if n <= len(hops) or n > HOPS:
            continue
        addr = None
        for word in rest.split():
            try:
                addr = str(ipaddress.ip_address(word.strip('[]()')))
                break
            except ValueError:
                pass
        times = [float(t.lstrip('<').replace(',', '.')) for t in route_probe.MS.findall(rest)]
        while len(hops) < n - 1:
            hops.append([None, None])
        hops.append([addr, round(sum(times) / len(times), 2) if addr and times else None])
        if addr == target:
            break
    return hops


def trace(target, *, windows=None, which=shutil.which, execute=subprocess.run):
    target = literal(target)
    win = os.name == 'nt' if windows is None else windows
    tool = which('tracert' if win else 'traceroute')
    if not tool:
        return {'status': 'missing'}
    args = ['-d', '-h', '20', '-w', '400'] if win else ['-n', '-I', '-m', '20', '-w', '1', '-q', '1']
    start = time.monotonic()
    try:
        done = execute([tool, *args, target], capture_output=True, timeout=26, check=False)
        output, status = done.stdout, 'ok' if not done.returncode else 'error'
    except subprocess.TimeoutExpired as exc:
        output, status = exc.stdout or b'', 'timeout'
    except OSError:
        return {'status': 'error'}
    hops = parse(output[:32768].decode(errors='replace'), target)
    return {'status': status, 'hops': hops, 'elapsed': round((time.monotonic() - start) * 1000)}


def ping(target):
    program = shutil.which('ping')
    if not program:
        return {'status': 'missing'}
    args = ['-n', '1', '-w', '500'] if os.name == 'nt' else ['-n', '-c', '1', '-W', '0.5']
    times = []
    for _ in range(2):
        route_probe._pace()
        try:
            proc = subprocess.run([program, *args, target], capture_output=True, timeout=.8, check=False)
        except subprocess.TimeoutExpired:
            continue
        except OSError:
            return {'status': 'error'}
        if proc.returncode not in (0, 1):
            return {'status': 'error'}
        if not proc.returncode:
            times.extend(route_probe.parse_ping(proc.stdout[:8192].decode(errors='replace'))['ms'][:1])
    return {'status': 'ok', 'times': times}


def valid(kind, result):
    if not isinstance(result, dict):
        return False
    if result in ({'status': 'missing'}, {'status': 'error'}):
        return True
    if kind == 'device':
        times = result.get('times')
        return (set(result) == {'status', 'times'} and result['status'] == 'ok'
                and isinstance(times, list) and len(times) <= 2 and route_probe.valid_times(times))
    if (set(result) != {'status', 'elapsed', 'hops'} or result['status'] not in ('ok', 'timeout', 'error')
            or type(result['elapsed']) is not int or not 0 <= result['elapsed'] <= 60000
            or not isinstance(result['hops'], list) or len(result['hops']) > HOPS):
        return False
    try:
        for row in result['hops']:
            if not isinstance(row, list) or len(row) != 2:
                return False
            ip, ms = row
            if ip is not None and (not isinstance(ip, str) or '%' in ip or str(ipaddress.ip_address(ip)) != ip):
                return False
            if ms is not None and (not ip or not route_probe.valid_times([ms])):
                return False
    except ValueError:
        return False
    return True


_pool = ThreadPoolExecutor(max_workers=LIMIT + 1, thread_name_prefix='peer-check')
_slots = {'trace': threading.BoundedSemaphore(1), 'device': threading.BoundedSemaphore(LIMIT)}
_seen = {}
_lock = threading.Lock()


def accept(envelope, key, source, nonce, send):
    if not isinstance(envelope, dict):
        return False
    try:
        job = envelope['job']
        expected = route_probe.offer(key, source, nonce, job)['mac']
        if not hmac.compare_digest(envelope['mac'], expected) or job['source'] != source:
            return False
        kind, target, now = job['check'], literal(job['target']), time.time()
        if kind not in _slots or not now < job['expires'] <= now + 120:
            return False
        with _lock:
            for ident in list(_seen):
                if _seen[ident] <= now:
                    del _seen[ident]
            if job['id'] in _seen or not _slots[kind].acquire(False):
                return False
            _seen[job['id']] = job['expires']
    except (KeyError, TypeError, ValueError):
        return False

    def work():
        try:
            result = trace(target) if kind == 'trace' else ping(target)
            if time.time() < job['expires']:
                if kind == 'device' and result.get('times'):
                    times = result['times']
                    note_link(source, target, time.time(), ms=sum(times) / len(times))
                send(job, result)
        finally:
            _slots[kind].release()
    _pool.submit(work)
    return True
