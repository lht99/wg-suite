import subprocess
import unittest
from unittest.mock import patch
import nas_gateway_rules as gateway


class LegacyPageTests(unittest.TestCase):
    def test_existing_legacy_is_reported_without_managed_table(self):
        checks = [{'name': name, 'ok': True, 'detail': {}} for name in
                  ('wireguard_identity', 'ipv4_forward', 'default_egress', 'wireguard_routes', 'iptables-legacy')]
        checks.append({'name': 'iptables-nft', 'ok': False, 'detail': 'unavailable'})
        report = {'checks': checks, 'interface': 'wg5', 'legacy': {'errors': []},
                  'forward_audit': {'routes': [], 'errors': [], 'truncated': False,
                                    'egress': None, 'forward_candidates': [], 'nat_candidates': []}}
        with patch.object(gateway.nas_gateway_check, 'inspect', return_value=report), \
             patch.object(gateway, 'status', return_value={'managed': False}), \
             patch.object(gateway, 'external_review', side_effect=subprocess.CalledProcessError(1, 'nft')), \
             patch.object(gateway, 'respond') as respond:
            gateway.page(None, {'interface': 'wg5'}, '/state', 'active')
            body = respond.call_args.args[2].decode()
            self.assertIn('Chi tiết route và firewall', body)
            self.assertNotIn('Bật NAS_GATEWAY_MANAGEMENT=1', body)
