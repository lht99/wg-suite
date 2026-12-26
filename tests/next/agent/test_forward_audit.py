import json
import unittest

import nas_forward_audit as audit


class AuditTests(unittest.TestCase):
    def test_sources_only_individual_addresses(self):
        sources, truncated = audit.peer_sources(
            'key 100.100.100.5/32, 0.0.0.0/0, ::/0\nother 100.100.100.100/32',
            '100.100.100.100')
        self.assertEqual(sources, ['100.100.100.5'])
        self.assertFalse(truncated)

    def test_source_route_and_legacy_egress(self):
        calls = []
        def execute(args):
            calls.append(args)
            if args[0] == 'wg':
                return 'key 100.100.100.5/32'
            return json.dumps([{'dev': 'ovs_eth0', 'gateway': '192.168.1.1'}])
        checks = [{'name': 'wireguard_identity', 'ok': True},
                  {'name': 'default_egress', 'ok': True, 'detail': {'dev': 'ovs_eth0'}}]
        legacy = {'rules': [
            {'table': 'nat', 'rule': '-A POSTROUTING -s 100.100.100.0/24 -o eth0 -j MASQUERADE'},
            {'table': 'filter', 'rule': '-A FORWARD -i wg5 -j ACCEPT'}]}
        result = audit.inspect({'interface': 'wg5', 'wg_ip': '100.100.100.100'}, checks, legacy, execute)
        self.assertTrue(result['routes'][0]['matches'])
        self.assertFalse(result['nat_candidates'][0]['egress_matches'])
        self.assertEqual(len(result['forward_candidates']), 1)
        self.assertIn(['ip', '-j', '-4', 'route', 'get', '1.1.1.1', 'from', '100.100.100.5', 'iif', 'wg5'], calls)

    def test_unknown_is_not_success(self):
        result = audit.inspect({'interface': 'wg5'}, [], {}, lambda _: '')
        self.assertTrue(result['errors'])
        self.assertFalse(result['routes'])
