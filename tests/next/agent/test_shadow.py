"""Exercise shadow with a fake controller and WireGuard; no host commands."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


class ShadowTests(unittest.TestCase):
    def test_shadow_plans_without_apply(self):
        app = Path(__file__).resolve().parents[3] / 'app/next/agent'
        fake = types.ModuleType('gateway_agent')
        fake.cfg = {'interface': 'wg5'}
        fake.SESSION = {'expires': 9999999999}
        fake.register = lambda: {'status': 'ok'}
        fake.registration_options = lambda: {'enabled': True, 'role': 'gateway'}
        fake.export_gateway = lambda: {'status': 'ok'}
        fake.build_desired = lambda response: {'peer': {'endpoint': ''}}
        fake.plan = lambda *args, **kwargs: {'add': [], 'update': [], 'remove': []}
        fake.sync = lambda: self.fail('shadow called sync')
        modules = {'gateway_agent': fake}
        if sys.platform == 'win32':
            # Only shadow is exercised; Linux file locking is not used here.
            modules['fcntl'] = types.ModuleType('fcntl')
        with patch.dict(sys.modules, modules), tempfile.TemporaryDirectory() as tmp:
            spec = importlib.util.spec_from_file_location('test_runner', app / 'runner.py')
            runner = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(runner)
            runner.STATE = Path(tmp)
            runner.PAUSE_FILE = Path(tmp) / 'sync-paused'
            runner.MODE = 'shadow'
            with patch.object(runner, 'dump', return_value={}), \
                 patch.object(runner.history, 'load_endpoint_history', return_value={}), \
                 patch.object(runner.time, 'sleep', side_effect=KeyboardInterrupt), \
                 patch('subprocess.run', side_effect=AssertionError('unexpected command')):
                with self.assertRaises(KeyboardInterrupt):
                    runner.shadow()
            health = json.loads((Path(tmp) / 'health.json').read_text())
            self.assertEqual(health['status'], 'ok')
            self.assertEqual(health['planned'], {'add': 0, 'update': 0, 'remove': 0})
