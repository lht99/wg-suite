import unittest
from unittest.mock import patch
from modules import planner, wg_apply, wg_dump


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.log = patch.object(planner, 'log')
        self.log.start()
        self.addCleanup(self.log.stop)

    def test_unmanaged_peer_is_preserved(self):
        result = planner.plan({'manual': {'allowed_ips': '10.0.0.1/32'}}, {})
        self.assertEqual(result, {'add': [], 'update': [], 'remove': []})

    def test_explicit_remove_scope(self):
        result = planner.plan({'a': {'public_key': 'a'}, 'b': {'public_key': 'b'}}, {}, remove_keys={'a'})
        self.assertEqual([p['public_key'] for p in result['remove']], ['a'])

    def test_roaming_endpoint_preserved(self):
        current = {'endpoint': 'a:1', 'allowed_ips': '10.0.0.1/32', 'persistent_keepalive': 'off'}
        desired = dict(current, endpoint='b:2')
        self.assertEqual(planner.compare_peer(current, desired, refresh_stale_endpoints=False), {})

    def test_update_only_changed_fields(self):
        peer = {'public_key': 'key', 'endpoint': 'roaming:1', 'allowed_ips': '10.0.0.2/32',
                'changes': {'allowed_ips': {'old': '10.0.0.1/32', 'new': '10.0.0.2/32'}}}
        with patch.object(wg_apply, 'run', return_value=True) as run, patch.object(wg_apply, 'log'):
            result = wg_apply.apply('wg5', {'update': [peer]})
        self.assertEqual(result['status'], 'ok')
        run.assert_called_once_with(['wg', 'set', 'wg5', 'peer', 'key', 'allowed-ips', '10.0.0.2/32'])

    def test_invalid_interface_rejected_before_command(self):
        with patch.object(wg_dump.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                wg_dump.dump('--help')
            run.assert_not_called()
