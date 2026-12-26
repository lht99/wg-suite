"""A new UDP port from the Controller: taken once, kept, and undone when the VPS is not reached. No WireGuard."""
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import nas_port as port
import store

A, B = ({'id': c * 16, 'port': n} for c, n in (('a', 52000), ('b', 53000)))


class PortTests(unittest.TestCase):
    def setUp(self):
        self.settings, self.now, self.log, self.port, self.own, self.fails = {}, 1000, [], 51820, True, ''
        self.agent = SimpleNamespace(cfg={'interface': 'wgs0'})

        def change(root, name, wanted):
            if self.fails:
                raise port.wg_tunnel.Failed(self.fails)
            self.port = wanted
        for item in (patch.object(store, 'setting', lambda k, d=None: json.loads(json.dumps(self.settings.get(k, d)))), patch.object(store, 'put', self.settings.__setitem__),
                     patch.object(port.wg_tunnel, 'saved', lambda root: {'wgs0': 'file'} if self.own else {}), patch.object(port.wg_tunnel, 'listen_port', lambda path: self.port),
                     patch.object(port.wg_tunnel, 'change_port', change), patch.object(port, 'WAITING', None)):
            item.start()
            self.addCleanup(item.stop)

    def tick(self, seconds=2):
        self.now += seconds
        port.tick(self.agent, self.log.append, lambda: self.now)

    def test_taken_once(self):
        port.heard({'udp': A})
        self.tick()
        self.assertEqual((self.port, port.report(self.agent)), (52000, {'port': 52000, 'order': '', 'problem': ''}))
        self.assertIn('51820 → 52000', port.heard({'udp': A}))
        self.assertEqual(port.report(self.agent)['order'], A['id'])
        self.port = 40000  # Somebody chose another one on this machine.
        self.tick(9999)
        self.assertEqual(self.port, 40000)
        port.heard({'udp': B})
        self.tick()
        self.assertEqual(self.port, 53000)

    def test_comes_back_when_the_vps_is_silent(self):
        port.heard({'udp': A})
        self.tick()
        self.tick(100)
        self.assertEqual(self.port, 52000)
        self.tick(30)
        self.assertEqual(self.port, 51820)
        self.assertIn('quay về 51820', port.report(self.agent)['problem'])
        port.heard({'udp': A})
        self.tick()
        self.assertEqual(self.port, 51820)  # Not again by itself.

    def test_what_cannot_be_done_is_said(self):
        self.fails = 'Port UDP 52000 đang có chương trình khác dùng.'
        port.heard({'udp': A})
        self.tick()
        self.assertEqual(port.report(self.agent), {'port': 51820, 'order': A['id'], 'problem': self.fails})
        self.own = False
        self.assertIsNone(port.report(self.agent))
        port.heard({'udp': B})
        self.tick()
        self.assertEqual(self.settings['udp']['state'], 'failed')

    def test_strange_orders_are_ignored(self):
        for order in (None, 5, {}, dict(A, port=80), dict(A, port='52000'), dict(A, port=True), dict(A, id='x'), dict(A, id=None)):
            port.heard({'udp': order})
            self.tick()
        self.assertEqual((self.port, self.settings), (51820, {}))


if __name__ == '__main__':
    unittest.main()
