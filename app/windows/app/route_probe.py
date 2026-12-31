"""Bounded, read-only route probes and authenticated job handling."""
import hashlib
import hmac
import base64
import binascii
import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time

MAX_RESULT = 16384
INTERNET = ('1.1.1.1', '8.8.8.8')
MS = re.compile(r'([<]?\d+(?:[.,]\d+)?)\s*ms\b', re.I)


def address(value):
    ip = ipaddress.ip_address(value)
    if ip.version != 4 or ip.is_multicast or ip.is_unspecified or ip.is_loopback:
        raise ValueError('invalid address')
    return str(ip)


def mac(key, body):
    raw = json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()
    return hmac.new(key.encode(), raw, hashlib.sha256).hexdigest()


def offer(key, source, nonce, job):
    body = {'protocol': 'route-job-v1', 'source': source, 'nonce': nonce, 'job': job}
    return {'job': job, 'mac': mac(key, body)}


def verified(key, source, nonce, envelope, now=None):
    try:
        job = envelope['job']
        expected = offer(key, source, nonce, job)['mac']
        if not hmac.compare_digest(envelope['mac'], expected):
            return None
        if not job_ok(job) or job['source'] != source:
            return None
        if job['expires'] <= (time.time() if now is None else now):
            return None
        return job
    except (KeyError, TypeError, ValueError):
        return None


def job_ok(job):
    try:
        if not isinstance(job, dict) or set(job) != {'id', 'round', 'source', 'target', 'expires', 'mode'}:
            return False
        if job['mode'] != 'ping':
            return False
        if not all(isinstance(job[k], str) and re.fullmatch(r'[a-f0-9]{32}', job[k]) for k in ('id', 'round')):
            return False
        if type(job['expires']) is not int:
            return False
        if job['source'] != 'controller':
            address(job['source'])
        address(job['target'])
        return True
    except (TypeError, ValueError):
        return False


def parse_ping(text):
    replies = [line for line in text.splitlines() if re.search(r'\b(?:ttl|icmp_seq)\s*[=:]', line, re.I)]
    times = [float(v.lstrip('<').replace(',', '.')) for line in replies for v in MS.findall(line)]
    times = times[:4]
    return {'received': len(times), 'sent': 4, 'ms': times}


def run(target, *, windows=None, which=shutil.which, execute=subprocess.run):
    target = address(target)
    windows = os.name == 'nt' if windows is None else windows

    def command(names, args, timeout, parser):
        program = next((p for name in names if (p := which(name))), None)
        if not program:
            return {'status': 'missing'}
        try:
            proc = execute([program, *args(program)], capture_output=True, timeout=timeout, check=False)
            text = proc.stdout[:65536].decode(errors='replace')
            data = parser(text)
            return dict(data, status='ok' if proc.returncode == 0 else 'failed')
        except subprocess.TimeoutExpired:
            return {'status': 'timeout'}
        except OSError:
            return {'status': 'error'}

    ping_args = lambda _: ['-n', '4', '-w', '1000', target] if windows else ['-n', '-c', '4', '-W', '1', target]
    ping = command(['ping'], ping_args, 8, parse_ping)
    result = {'ping': ping}
    path = path_route(target, windows=windows, which=which, execute=execute)
    result.update(path)
    if target in INTERNET:
        result.update(as_exit(path))
    return result


def exit_route(target, *, windows, which=shutil.which, execute=subprocess.run):
    """Compatibility view of the route used for Internet exit detection."""
    if target not in INTERNET:
        return {}
    return as_exit(path_route(target, windows=windows, which=which, execute=execute))


def as_exit(path):
    return {k: path[v] for k, v in (('exit_peer', 'route_peer'), ('exit_native', 'route_native')) if v in path}


def path_route(target, *, windows, which=shutil.which, execute=subprocess.run):
    """Read the selected OS route and live WireGuard peer without changing either."""
    target = address(target)
    def output(args):
        proc = execute(args, capture_output=True, timeout=5, check=False)
        if proc.returncode:
            raise OSError('route unavailable')
        return proc.stdout[:65536].decode(errors='replace').strip()
    try:
        if windows:
            shell = which('powershell')
            if not shell:
                return {}
            command = "(Find-NetRoute -RemoteIPAddress '%s' | Where-Object { $_.DestinationPrefix } | Select-Object -First 1).InterfaceAlias" % target
            interface = output([shell, '-NoProfile', '-NonInteractive', '-Command', command])
        else:
            ip = which('ip')
            if not ip:
                return {}
            words = output([ip, '-j', 'route', 'get', target])
            interface = json.loads(words)[0].get('dev', '') if words else ''
        wg = which('wg')
        if not wg and windows:
            candidate = os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), 'WireGuard', 'wg.exe')
            wg = candidate if os.path.isfile(candidate) else None
        if not interface or not wg:
            return {}
        interfaces = output([wg, 'show', 'interfaces'])
        if (' ' + interface.casefold() + ' ') not in (' ' + interfaces.casefold() + ' '):
            return {'route_native': True}
        matches = []
        for line in output([wg, 'show', 'all', 'allowed-ips']).splitlines():
            fields = line.split('\t', 2) if '\t' in line else line.split(None, 2)
            if len(fields) != 3 or fields[0].casefold() != interface.casefold() or not public_key(fields[1]):
                continue
            for item in fields[2].replace(',', ' ').split():
                try:
                    net = ipaddress.ip_network(item, strict=False)
                    if ipaddress.ip_address(target) in net:
                        matches.append((net.prefixlen, fields[1]))
                except ValueError:
                    pass
        if not matches:
            return {}
        peer = max(matches)[1]
        result = {'route_peer': peer}
        try:
            for line in output([wg, 'show', interface, 'latest-handshakes']).splitlines():
                key, stamp = line.split()
                if key == peer and stamp.isdigit():
                    age = int(time.time()) - int(stamp) if int(stamp) else -1
                    if -1 <= age <= 315360000:
                        result['handshake_age'] = age
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        return result
    except (OSError, subprocess.SubprocessError, ValueError, IndexError, TypeError):
        return {}


def public_key(value):
    try:
        return isinstance(value, str) and len(base64.b64decode(value, validate=True)) == 32
    except (ValueError, binascii.Error):
        return False


def result_ok(result):
    """Accept only bounded structured data, never command output."""
    try:
        if len(json.dumps(result, allow_nan=False).encode()) > MAX_RESULT or set(result) - {'ping', 'exit_peer', 'exit_native', 'route_peer', 'route_native', 'handshake_age'} or 'ping' not in result:
            return False
        if 'route_native' in result and (result['route_native'] is not True or result.get('route_peer')):
            return False
        if result.get('route_peer') is not None and not public_key(result['route_peer']):
            return False
        if 'handshake_age' in result and (type(result['handshake_age']) is not int or not -1 <= result['handshake_age'] <= 315360000):
            return False
        if 'exit_native' in result and (result['exit_native'] is not True or result.get('exit_peer')):
            return False
        if result.get('exit_peer') is not None and not public_key(result['exit_peer']):
            return False
        ping = result['ping']
        if ping['status'] not in ('ok', 'failed', 'missing', 'timeout', 'error'):
            return False
        if set(ping) - {'status', 'received', 'sent', 'ms'}:
            return False
        if 'ms' in ping:
            if ping['sent'] != 4 or type(ping['received']) is not int or ping['received'] != len(ping['ms']):
                return False
            if not isinstance(ping['ms'], list) or len(ping['ms']) > 4 or not valid_times(ping['ms']):
                return False
        return True
    except (ValueError, TypeError, KeyError, OverflowError):
        return False


def valid_times(values):
    return all(type(v) in (int, float) and 0 <= v <= 60000 for v in values)


class Worker:
    """Bound ping work and retry cached results without running duplicate jobs."""
    def __init__(self):
        self.lock = threading.Lock()
        self.running = set()
        self.cache = {}

    def accept(self, envelope, key, source, nonce, send):
        job = verified(key, source, nonce, envelope)
        if not job:
            return False
        with self.lock:
            if len(self.running) >= 4 or job['id'] in self.running:
                return False
            self.running.add(job['id'])

        def work():
            try:
                with self.lock:
                    result = self.cache.get(job['id'])
                if result is None:
                    result = run(job['target'])
                    with self.lock:
                        if len(self.cache) >= 32:
                            self.cache.pop(next(iter(self.cache)))
                        self.cache[job['id']] = result
                if time.time() < job['expires']:
                    send(job, result)
            finally:
                with self.lock:
                    self.running.discard(job['id'])
        threading.Thread(target=work, daemon=True).start()
        return True
