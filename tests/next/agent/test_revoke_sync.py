import builtins
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch


def load_agent():
    path = Path(__file__).resolve().parents[3] / 'app/next/agent' / 'gateway_agent.py'
    real_open = builtins.open
    def open_config(name, *args, **kwargs):
        if str(name).endswith('config.json'):
            return io.StringIO('{"interface":"wg5","wg_ip":"100.100.100.100"}')
        return real_open(name, *args, **kwargs)
    with patch('builtins.open', side_effect=open_config):
        spec = importlib.util.spec_from_file_location('test_gateway_agent', path)
        agent = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(agent)
    return agent


class SyncRevocationTests(unittest.TestCase):
    def test_sync_removes_only_managed_after_verified_export(self):
        agent = load_agent()
        current = {'allowed': {}, 'revoked': {}, 'manual': {}}
        desired = {'allowed': {}}
        agent.managed_revocation_allowed = lambda: True
        agent.registration_options = lambda: {'enabled': True}
        agent.export_gateway = lambda: {'status': 'ok', 'gateway': '100.100.100.100',
                                       'export_complete': True, 'response_auth': {}}
        agent.build_desired = lambda response: desired
        agent.endpoint_policy = lambda: (False, 120, 45)
        agent.dump = lambda iface: dict(current)
        agent.rx_activity.annotate = lambda value: value
        agent.load_managed_keys = lambda: {'allowed', 'revoked'}
        agent.load_endpoint_history = lambda: {}
        agent.save_managed_keys = lambda keys: None
        agent.log = lambda *args, **kwargs: None
        agent.compare_peer = lambda *args, **kwargs: {}
        seen = []
        def plan(live, wanted, remove_keys, **kwargs):
            seen.append(remove_keys)
            return {'add': [], 'update': [], 'remove': list(remove_keys)}
        def apply(iface, result):
            for key in result['remove']:
                current.pop(key)
            return {'failed': [], 'succeeded': result['remove']}
        agent.plan, agent.apply = plan, apply
        self.assertEqual(agent.sync()['status'], 'ok')
        self.assertEqual(seen, [{'revoked'}])
        self.assertIn('manual', current)
        self.assertNotIn('revoked', current)
        # Deleted on the Controller: also a peer this agent does not remember, but never one it still gets.
        agent.export_gateway = lambda: {'status': 'ok', 'gateway': '100.100.100.100', 'export_complete': True,
                                       'response_auth': {}, 'removed': ['orphan', 'allowed', 'absent', 5]}
        current['orphan'] = {}
        self.assertEqual(agent.sync()['status'], 'ok')
        self.assertEqual(seen[-1], {'orphan'})
        self.assertEqual(set(current), {'allowed', 'manual'})
        agent.managed_revocation_allowed = lambda: False
        current['orphan'] = {}
        agent.sync()
        self.assertIn('orphan', current)
