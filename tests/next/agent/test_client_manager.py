import ipaddress
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import nas_client
import nas_manager as manager
import store
import wg_tunnel

CONFIG = {'address': '10.9.9.5', 'network': '10.9.9.0/24', 'label': 'PC', 'dns': '', 'missing': [], 'peers': [
    {'wg_ip': '10.9.9.1', 'label': 'VPS', 'public_key': 'V' * 43 + '=', 'endpoint': 'vpn.example:51820', 'allowed_ips': ['10.9.9.0/24'], 'keepalive': 25, 'live': True, 'internet': False}]}


class Child:
    def __init__(self, port):
        self.port, self.stopped = port, False

    def stop(self):
        self.stopped = True


class SwitchTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.root, self.up, self.started = Path(folder.name), {'wgs0'}, []
        for item in (patch.object(store, 'ROOT', self.root), patch.object(wg_tunnel, 'interfaces', lambda: list(self.up)), patch.object(wg_tunnel, 'quick', self.quick),
                     patch.object(wg_tunnel, 'run', lambda *a, **k: wg_tunnel.public_key(self.key)), patch.object(manager, 'start', lambda n, p: self.started.append((n, p))),
                     patch.object(nas_client, 'start', lambda n: self.started.append((n, 'client'))), patch.dict(manager.CHILDREN, clear=True), patch.dict(nas_client.RUNNING, clear=True),
                     patch.object(wg_tunnel, 'networks_in_use', lambda: []), patch('builtins.print')):
            item.start()
            self.addCleanup(item.stop)
        self.key, self.fail = wg_tunnel.new_key(), False
        self.path = self.root / 'wireguard/wgs0.conf'
        manager.keep.write_tunnel(self.path, wg_tunnel.text('10.9.9.3/24', self.key, 51820, []))
        self.before = manager.keep.read_tunnel(self.path)
        manager.write({'auth': {}, 'instances': [{'interface': 'wgs0', 'port': 44351}]})
        self.child = manager.CHILDREN['wgs0'] = Child(44351)

    def quick(self, action, path):
        if action == 'up' and self.fail:
            self.fail = False
            raise wg_tunnel.Failed('không lên')
        (self.up.add if action == 'up' else self.up.discard)(path.stem)

    def approve(self):
        import json
        join = nas_client.Join('vpn.example', 9555, manager.remember_client, manager.make_room('wgs0'))
        join.approved(json.dumps({'key': 'a' * 64, 'tunnel': {'config': CONFIG, 'vps_ip': '10.9.9.1', 'port': 9555, 'public_key': 'V' * 43 + '='}}))
        return join

    def test_gateway_becomes_client(self):
        self.assertEqual(self.approve().result['interface'], 'wgs0')
        self.assertTrue(self.child.stopped)
        data = store.manager()
        self.assertEqual((data['instances'], data['clients']), ([], ['wgs0']))
        self.assertIn('Endpoint = vpn.example:51820', manager.keep.read_tunnel(self.path))
        self.assertEqual((self.up, nas_client.names()), ({'wgs0'}, ['wgs0']))

    def test_the_gateway_comes_back_when_the_client_does_not_start(self):
        self.fail = True
        with self.assertRaises(wg_tunnel.Failed):
            self.approve()
        self.assertEqual(manager.keep.read_tunnel(self.path), self.before)
        self.assertEqual(store.manager()['instances'], [{'interface': 'wgs0', 'port': 44351}])
        self.assertEqual((self.up, self.started, store.manager()['clients']), ({'wgs0'}, [('wgs0', 44351)], []))

    def test_a_leftover_range_is_cleared_then_the_client_joins(self):
        VPN, state = ipaddress.ip_network('10.9.9.0/24'), {'cleared': False}
        with patch.object(wg_tunnel, 'networks_in_use', lambda: [] if state['cleared'] else [('wgs-old', VPN)]), \
                patch.object(wg_tunnel, 'free_overlap', lambda network: state.__setitem__('cleared', True) or True):
            self.assertEqual(self.approve().result['interface'], 'wgs0')
        self.assertTrue(state['cleared'])

    def test_a_leftover_that_cannot_be_cleared_tells_the_user_to_reboot(self):
        VPN = ipaddress.ip_network('10.9.9.0/24')
        with patch.object(wg_tunnel, 'networks_in_use', lambda: [('wgs-old', VPN)]), patch.object(wg_tunnel, 'free_overlap', lambda network: False):
            with self.assertRaisesRegex(ValueError, 'khởi động lại'):
                self.approve()

    def test_only_on_windows_and_only_own_tunnels(self):
        with patch.object(nas_client, 'AVAILABLE', False), self.assertRaisesRegex(manager.Invalid, 'Windows'):
            manager.join({'controller': 'a.b', 'port': 1, 'mode': 'client'})
        with self.assertRaisesRegex(manager.Invalid, 'wg7'):
            manager.join({'controller': 'a.b', 'port': 1, 'mode': 'client', 'replace': 'wg7'})


if __name__ == '__main__':
    unittest.main()
