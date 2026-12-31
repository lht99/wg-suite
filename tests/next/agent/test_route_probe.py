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
    def test_shared_linux_image_installs_ping(self):
        # The system harness supplies a fake ping, even if the image has none.
        dockerfile = Path(__file__).resolve().parents[3] / 'Dockerfile'
        recipe = dockerfile.read_text(encoding='utf-8').replace('\\\n', ' ')
        self.assertRegex(recipe, r'\bapt-get\s+install\s+[^&;|\n]*\biputils-ping\b')

    def test_slow_target_does_not_block_other_results(self):
        worker = probe.Worker()
        release, quick = threading.Event(), threading.Event()
        def run(target):
            if target == '10.8.0.2':
                release.wait(5)
            return {'ping': {}}
        def send(job, result):
            if job['id'] == 'fast':
                quick.set()
        with patch.object(probe, 'verified', side_effect=lambda k, s, n, envelope: envelope), \
                patch.object(probe, 'run', side_effect=run):
            try:
                for name, target in (('slow', '10.8.0.2'), ('fast', '10.8.0.3')):
                    job = {'id': name, 'target': target, 'mode': 'ping', 'expires': 1e12}
                    self.assertTrue(worker.accept(job, '', '', '', send))
                self.assertTrue(quick.wait(2))
            finally:
                release.set()

    def test_ping_worker_runs_at_most_twelve_distinct_jobs(self):
        worker, release, finished = probe.Worker(), threading.Event(), threading.Event()
        sent = []
        def run(target):
            release.wait(5)
            return {'ping': {}}
        def send(job, result):
            sent.append(job['id'])
            if len(sent) == 12:
                finished.set()
        with patch.object(probe, 'verified', side_effect=lambda k, s, n, envelope: envelope), \
                patch.object(probe, 'run', side_effect=run):
            jobs = [{'id': str(i), 'target': '10.8.0.4', 'mode': 'ping', 'expires': 1e12} for i in range(13)]
            try:
                for job in jobs[:12]:
                    self.assertTrue(worker.accept(job, '', '', '', send))
                self.assertFalse(worker.accept(jobs[0], '', '', '', send))
                self.assertFalse(worker.accept(jobs[12], '', '', '', send))
            finally:
                release.set()
            self.assertTrue(finished.wait(5))

    def test_ping_commands_only(self):
        for windows in (False, True):
            commands = []
            def execute(args, **kwargs):
                commands.append(args[0])
                return SimpleNamespace(stdout=b'Reply time=12ms TTL=64', returncode=0)
            result = probe.run('10.8.0.4', windows=windows,
                               which=lambda name: name if name == 'ping' else None, execute=execute)
            self.assertEqual(commands, ['ping'] * 4)
            self.assertEqual(set(result), {'ping'})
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
                first = args[0] == 'ping' and sum(a[0] == 'ping' for a, _ in calls) == 1
                text = b'Reply time=12ms TTL=64' if first else b''
                return SimpleNamespace(stdout=text, returncode=0)
            result = probe.run('10.8.0.4', windows=windows, which=lambda name: name, execute=execute)
            self.assertEqual(result['ping']['received'], 1)
            self.assertEqual(len([args for args, _ in calls if args[0] == 'ping']), 4)
            self.assertTrue(all(args[2 if windows else 3] == '1' for args, _ in calls if args[0] == 'ping'))
            self.assertTrue(all(not kw.get('shell') for _, kw in calls))
            self.assertTrue(probe.result_ok(result))

    def test_missing_and_timeout(self):
        result = probe.run('10.8.0.4', windows=False, which=lambda _: None)
        self.assertEqual(result['ping']['status'], 'missing')
        def timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired('probe', 1)
        result = probe.run('10.8.0.4', windows=True, which=lambda name: name, execute=timeout)
        self.assertEqual(result['ping'], {'status': 'timeout', 'sent': 4, 'received': 0, 'ms': []})

    def test_first_reply_precedes_final_average_and_loss(self):
        events = []
        def execute(args, **kw):
            events.append('sent')
            self.assertLess(kw['timeout'], 1)
            if events.count('sent') in (1, 4):
                raise subprocess.TimeoutExpired('ping', kw['timeout'])
            ms = 13 if events.count('sent') == 2 else 17
            return SimpleNamespace(stdout=f'time={ms} ms ttl=64'.encode(), returncode=0)
        result = probe.run('10.8.0.4', windows=False, which=lambda n: n if n == 'ping' else None,
                           execute=execute, preview=events.append)
        self.assertEqual(events, ['sent', 'sent', 13, 'sent', 'sent'])
        self.assertEqual(result['ping'], {'status': 'ok', 'sent': 4, 'received': 2, 'ms': [13, 17]})

    def test_rejects_commands_and_oversized_results(self):
        with self.assertRaises(ValueError):
            probe.run('10.8.0.4; anything')
        result = {'ping': {'status': 'ok', 'sent': 4, 'received': 5, 'ms': [1] * 5}}
        self.assertFalse(probe.result_ok(result))
        self.assertFalse(probe.result_ok({'ping': {'status': 'ok'}, 'extra': {}}))
