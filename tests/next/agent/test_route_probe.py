"""Read-only probe command limits and output parsing."""
from pathlib import Path
import base64
import subprocess
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'app/common'))
import route_probe as probe


class ProbeTests(unittest.TestCase):
    def test_ping_worker_runs_at_most_four_distinct_jobs(self):
        worker, release, finished = probe.Worker(), threading.Event(), threading.Event()
        sent = []
        def run(target, *, ping_only):
            self.assertTrue(ping_only)
            release.wait(5)
            return {'ping': {}}
        def send(job, result):
            sent.append(job['id'])
            if len(sent) == 4:
                finished.set()
        with patch.object(probe, 'verified', side_effect=lambda k, s, n, envelope: envelope), \
                patch.object(probe, 'run', side_effect=run):
            jobs = [{'id': str(i), 'target': '10.8.0.4', 'mode': 'ping', 'expires': 1e12} for i in range(5)]
            try:
                for job in jobs[:4]:
                    self.assertTrue(worker.accept(job, '', '', '', send))
                self.assertFalse(worker.accept(jobs[0], '', '', '', send))
                self.assertFalse(worker.accept(jobs[4], '', '', '', send))
            finally:
                release.set()
            self.assertTrue(finished.wait(5))

    def test_ping_only_never_runs_trace(self):
        for windows in (False, True):
            commands = []
            def execute(args, **kwargs):
                commands.append(args[0])
                return SimpleNamespace(stdout=b'Reply time=12ms TTL=64', returncode=0)
            result = probe.run('10.8.0.4', windows=windows, ping_only=True,
                               which=lambda name: name if name == 'ping' else None, execute=execute)
            self.assertEqual(commands, ['ping'])
            self.assertNotIn('trace', result)
            self.assertTrue(probe.result_ok(result))
    def test_exit_uses_live_route_and_longest_prefix(self):
        key = base64.b64encode(b'a' * 32).decode()
        other = base64.b64encode(b'b' * 32).decode()
        def execute(args, **kwargs):
            if args[0] == 'ip':
                out = b'[{"dev":"wg0"}]'
            elif args[0] == 'powershell':
                out = b'wg0'
            elif args[-1] == 'interfaces':
                out = b'wg0'
            else:
                out = ('wg0 %s 0.0.0.0/0\nwg0 %s 1.1.1.1/32\n' % (other, key)).encode()
            return SimpleNamespace(stdout=out, returncode=0)
        for windows in (False, True):
            self.assertEqual(probe.exit_route('1.1.1.1', windows=windows,
                which=lambda name: name, execute=execute), {'exit_peer': key})
        self.assertEqual(probe.exit_route('1.1.1.1', windows=False, which=lambda _: None), {})
        self.assertEqual(probe.exit_route('10.8.0.1', windows=False, which=lambda _: 'ip'), {})
    def test_windows_and_linux_commands(self):
        for windows in (False, True):
            calls = []
            def execute(args, **kwargs):
                calls.append((args, kwargs))
                text = b'Reply time=12ms TTL=64' if len(calls) == 1 else b'  1  12 ms  10.8.0.1'
                return SimpleNamespace(stdout=text, returncode=0)
            result = probe.run('10.8.0.4', windows=windows, which=lambda name: name, execute=execute)
            self.assertEqual(result['ping']['received'], 1)
            self.assertEqual(result['trace']['hops'][0]['ip'], '10.8.0.1')
            self.assertIn('4', calls[0][0])
            self.assertIn('15', calls[1][0])
            self.assertTrue(all(not kw.get('shell') for _, kw in calls))
            self.assertTrue(probe.result_ok(result))

    def test_missing_timeout_and_tracepath(self):
        result = probe.run('10.8.0.4', windows=False, which=lambda _: None)
        self.assertEqual(result['ping']['status'], 'missing')
        self.assertEqual(result['trace']['status'], 'missing')
        def timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired('probe', 1)
        result = probe.run('10.8.0.4', windows=True, which=lambda name: name, execute=timeout)
        self.assertEqual(result['trace']['status'], 'timeout')
        result = probe.run('10.8.0.4', windows=False,
            which=lambda name: name if name == 'tracepath' else None,
            execute=lambda *a, **kw: SimpleNamespace(stdout=b' 1: 10.8.0.1 0.3ms', returncode=0))
        self.assertEqual(result['trace']['hops'][0]['hop'], 1)

    def test_rejects_commands_and_oversized_results(self):
        with self.assertRaises(ValueError):
            probe.run('10.8.0.4; anything')
        result = {'ping': {'status': 'ok', 'sent': 4, 'received': 5, 'ms': [1] * 5},
                  'trace': {'status': 'missing'}}
        self.assertFalse(probe.result_ok(result))
