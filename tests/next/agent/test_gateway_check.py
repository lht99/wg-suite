import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import nas_gateway_check as gateway


class GatewayTests(unittest.TestCase):
    def test_selected_identity_and_read_only_commands(self):
        calls = []
        def execute(args):
            calls.append(args)
            if args[0] != 'ip':
                return ''
            if 'get' in args:
                return json.dumps([{'dev': 'eth0', 'gateway': '192.0.2.1'}])
            if 'dev' in args:
                return json.dumps([{'dst': '100.100.100.0/24'}])
            return json.dumps([{'priority': 0}, {'priority': 32766}])
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / 'interface-active.json').write_text(json.dumps({
                'version': 1, 'interface': 'wg5', 'wg_ip': '100.100.100.100', 'public_key': 'key'}))
            (Path(d) / 'install-complete.json').touch()
            with patch.object(gateway.nas_install, 'inspect_interface',
                              return_value=('key', ['100.100.100.100'])):
                result = gateway.inspect({'interface': 'wg5', 'wg_ip': '100.100.100.100'},
                                         d, execute, forwarding=1)
        checks = {c['name']: c['ok'] for c in result['checks']}
        self.assertTrue(checks['wireguard_identity'])
        self.assertTrue(checks['wireguard_routes'])
        self.assertTrue(checks['ipv4_forward'])
        self.assertTrue(result['read_only'])
        self.assertTrue(all(a[0] == 'ip' or '-S' in a or
                            (a[:2] == ['wg', 'show'] and a[-1] == 'allowed-ips') or
                            a == ['nft', '-j', 'list', 'ruleset'] for a in calls))

    def test_unavailable_commands_and_forwarding(self):
        def unavailable(args):
            raise FileNotFoundError()
        with patch.object(gateway.nas_install, 'inspect_interface', side_effect=ValueError()):
            result = gateway.inspect({'interface': 'wg5', 'wg_ip': '100.100.100.100'},
                                     '/nonexistent', unavailable, forwarding=0)
        self.assertFalse(any(c['ok'] for c in result['checks']))
