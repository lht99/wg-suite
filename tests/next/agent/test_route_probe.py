"""Read-only probe command limits and output parsing."""
from pathlib import Path
import subprocess
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'app/common'))
import route_probe as probe


class ProbeTests(unittest.TestCase):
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
