"""Another VPN address from the Controller: taken once, undone when the VPS is not reached, never lost in between. No WireGuard."""
import ipaddress
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import nas_address as address
import nas_install
import store

A, B = ({'id': c * 16, 'ip': ip} for c, ip in (('a', '10.8.0.6'), ('b', '10.8.0.5')))


class AddressTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)
        self.settings = {'config': {'wg_ip': '10.8.0.3', 'port': 1}, 'identity': {'version': 1, 'interface': 'wgs0', 'wg_ip': '10.8.0.3', 'public_key': 'K'}}
        self.now, self.log, self.live, self.own, self.fails = 1000, [], '10.8.0.3', True, ''
        self.agent = SimpleNamespace(cfg={'interface': 'wgs0', 'wg_ip': '10.8.0.3'}, SESSION={'id': 1}, MANAGED_NETWORK=ipaddress.ip_network('10.8.0.0/29'), _LAST_DESIRED={})
        for name in (nas_install.ACTIVE, nas_install.COMPLETE):
            nas_install.write_record(self.state / name, self.settings['identity'])

        def change(root, name, ip):
            if self.fails and ip != '10.8.0.3':
                raise address.wg_tunnel.Failed(self.fails)
            self.live = ip
        for item in (patch.object(store, 'STATE', self.state), patch.object(store, 'setting', lambda k, d=None: json.loads(json.dumps(self.settings.get(k, d)))),
                     patch.object(store, 'put', self.settings.__setitem__), patch.object(address.wg_tunnel, 'saved', lambda root: {'wgs0': 'file'} if self.own else {}),
                     patch.object(address.wg_tunnel, 'change_address', change), patch.object(address, 'WAITING', None)):
            item.start()
            self.addCleanup(item.stop)

    def tick(self, seconds=2):
        self.now += seconds
        return address.tick(self.agent, self.log.append, lambda: self.now)

    def heard(self, order=None):
        return address.heard(self.agent, {'address': order})

    def everywhere(self):
        files = [nas_install.read_record(self.state / n)['wg_ip'] for n in (nas_install.ACTIVE, nas_install.COMPLETE)]
        return {self.live, self.agent.cfg['wg_ip'], self.settings['config']['wg_ip'], self.settings['identity']['wg_ip'], *files}

    def test_taken_once(self):
        self.heard(A)
        self.assertTrue(self.tick())
        self.assertEqual((self.everywhere(), self.agent.SESSION['id'], address.report(self.agent)), ({'10.8.0.6'}, None, {'order': '', 'problem': ''}))
        self.assertIn('10.8.0.3 → 10.8.0.6', self.heard())
        self.assertEqual(address.report(self.agent), {'order': A['id'], 'problem': ''})
        self.assertFalse(self.tick(9999))
        self.heard(B)
        self.assertTrue(self.tick())
        self.assertEqual(self.everywhere(), {'10.8.0.5'})

    def test_comes_back_when_the_vps_is_silent(self):
        self.heard(A)
        self.tick()
        self.assertFalse(self.tick(100))
        self.assertTrue(self.tick(30))
        self.assertEqual(self.everywhere(), {'10.8.0.3'})
        self.assertIn('quay về 10.8.0.3', self.heard(A))
        self.assertIn('quay về 10.8.0.3', address.report(self.agent)['problem'])
        self.assertFalse(self.tick(9999))  # Not again by itself.

    def test_controller_changed_but_its_answer_was_lost(self):
        self.heard(A)
        self.tick()
        self.tick(130)
        self.assertEqual(self.live, '10.8.0.3')
        self.assertTrue(self.tick(130))  # Nobody answers there: the new one again.
        self.assertEqual(self.everywhere(), {'10.8.0.6'})
        self.heard()
        self.assertEqual(self.settings['address']['state'], 'done')

    def test_cut_off_half_way(self):
        self.settings['address'] = dict(A, old='10.8.0.3', state='trying', since=1000)
        self.live = '10.8.0.6'
        address.recover(self.agent)
        self.assertEqual(self.everywhere(), {'10.8.0.3'})

    def test_what_cannot_be_done_is_said(self):
        self.fails = 'IP 10.8.0.6 đang có interface khác.'
        self.heard(A)
        self.tick()
        self.assertEqual((self.everywhere(), address.report(self.agent)), ({'10.8.0.3'}, {'order': A['id'], 'problem': self.fails}))
        self.own = False
        self.assertIsNone(address.report(self.agent))
        self.heard(B)
        self.tick()
        self.assertEqual((self.live, self.settings['address']['state']), ('10.8.0.3', 'failed'))

    def test_strange_orders_are_ignored(self):
        for order in (None, 5, {}, dict(A, ip='10.9.0.1'), dict(A, ip='10.8.0.0'), dict(A, ip='10.8.0.7/32'), dict(A, ip=168296454), dict(A, ip=None), dict(A, id='x')):
            if order != dict(A, ip='10.8.0.7/32'):
                self.heard(order)
                self.assertFalse(self.tick())
        self.heard(dict(A, ip='10.8.0.7/32'))
        self.assertFalse(self.tick())
        self.assertEqual((self.live, 'address' in self.settings), ('10.8.0.3', False))


if __name__ == '__main__':
    unittest.main()
