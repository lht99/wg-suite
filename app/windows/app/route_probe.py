"""Bounded, read-only route probes and authenticated job handling."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time

MAX_RESULT = 16384
MAX_HOPS = 15
IP = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')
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
        if not isinstance(job, dict) or set(job) != {'id', 'round', 'source', 'target', 'expires'}:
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


def parse_trace(text):
    hops = []
    for line in text.splitlines():
        if '[LOCALHOST]' in line or 'pmtu' in line:
            continue
        match = re.match(r'^\s*(\d+)\s*(?:\??:|\s)', line)
        if not match:
            continue
        number = int(match[1])
        if not 1 <= number <= MAX_HOPS or any(h['hop'] == number for h in hops):
            continue
        ips = []
        for candidate in IP.findall(line):
            try:
                ips.append(str(ipaddress.IPv4Address(candidate)))
            except ValueError:
                pass
        times = [float(v.lstrip('<').replace(',', '.')) for v in MS.findall(line)][:3]
        hops.append({'hop': number, 'ip': ips[0] if ips else None, 'ms': times})
    return sorted(hops, key=lambda h: h['hop'])[:MAX_HOPS]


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
    if windows:
        trace = command(['tracert'], lambda _: ['-d', '-h', '15', '-w', '1000', target], 25,
                        lambda t: {'hops': parse_trace(t)})
    else:
        trace = command(['traceroute'], lambda _: ['-n', '-m', '15', '-q', '1', '-w', '1', target], 25,
                        lambda t: {'hops': parse_trace(t)})
        if trace['status'] == 'missing':
            trace = command(['tracepath'], lambda _: ['-n', '-m', '15', target], 25,
                            lambda t: {'hops': parse_trace(t)})
    return {'ping': ping, 'trace': trace}


def result_ok(result):
    """Accept only bounded structured data, never command output."""
    try:
        if len(json.dumps(result, allow_nan=False).encode()) > MAX_RESULT or set(result) != {'ping', 'trace'}:
            return False
        for name in ('ping', 'trace'):
            part = result[name]
            if part['status'] not in ('ok', 'failed', 'missing', 'timeout', 'error'):
                return False
            if set(part) - ({'status', 'received', 'sent', 'ms'} if name == 'ping' else {'status', 'hops'}):
                return False
        ping, trace = result['ping'], result['trace']
        if 'ms' in ping:
            if ping['sent'] != 4 or type(ping['received']) is not int or ping['received'] != len(ping['ms']):
                return False
            if not isinstance(ping['ms'], list) or len(ping['ms']) > 4 or not valid_times(ping['ms']):
                return False
        if 'hops' in trace:
            if not isinstance(trace['hops'], list) or len(trace['hops']) > MAX_HOPS:
                return False
            seen = set()
            for hop in trace['hops']:
                if set(hop) != {'hop', 'ip', 'ms'} or type(hop['hop']) is not int or not 1 <= hop['hop'] <= MAX_HOPS:
                    return False
                if hop['hop'] in seen or not isinstance(hop['ms'], list) or len(hop['ms']) > 3 or not valid_times(hop['ms']):
                    return False
                seen.add(hop['hop'])
                if hop['ip'] is not None:
                    ipaddress.IPv4Address(hop['ip'])
        return True
    except (ValueError, TypeError, KeyError, OverflowError):
        return False


def valid_times(values):
    return all(type(v) in (int, float) and 0 <= v <= 60000 for v in values)


class Worker:
    """One probe per process. Retry a cached result when the same job is offered again."""
    def __init__(self):
        self.lock = threading.Lock()
        self.busy = False
        self.cache = {}

    def accept(self, envelope, key, source, nonce, send):
        job = verified(key, source, nonce, envelope)
        if not job:
            return False
        with self.lock:
            if self.busy:
                return False
            self.busy = True

        def work():
            try:
                result = self.cache.get(job['id'])
                if result is None:
                    result = run(job['target'])
                    if len(self.cache) >= 32:
                        self.cache.pop(next(iter(self.cache)))
                    self.cache[job['id']] = result
                if time.time() < job['expires']:
                    send(job, result)
            finally:
                with self.lock:
                    self.busy = False
        threading.Thread(target=work, daemon=True).start()
        return True
