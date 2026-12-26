"""Following the Controller to another VPS: go, stay, and come back. No WireGuard, no network."""
import ipaddress
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import nas_move as move
import store

KEY = 'A' * 43 + '='
ORDER = {'id': 'm1', 'host': '203.0.113.9', 'port': 9666, 'udp': 51999, 'public_key': KEY}


class MoveTests(unittest.TestCase):
    def setUp(self):
        self.shut, self.asked, self.answer = '', [], None
        self.settings, self.endpoint, self.now, self.log = {'config': {'controller': '10.9.9.1', 'port': 9555}}, '192.0.2.1:51820', 1000, []
        self.agent = SimpleNamespace(registration_options=lambda: {'key': 'r' * 40}, local_public_key=lambda: 'ME', cfg={'wg_ip': '10.9.9.2', 'interface': 'wg5', 'controller': '10.9.9.1', 'port': 9555}, SESSION={'id': 's', 'key': 'k', 'expires': 9}, MANAGED_NETWORK=ipaddress.ip_network('10.9.9.0/24'))

        def run(command, **options):
            self.assertEqual(command[:5] + command[5:6], ['wg', 'set', 'wg5', 'peer', KEY, 'endpoint'])
            self.endpoint = command[6]
        for item in (patch.object(store, 'setting', lambda k, d=None: json.loads(json.dumps(self.settings.get(k, d)))), patch.object(store, 'put', self.settings.__setitem__),
                     patch.object(move, 'recent', lambda name: {KEY: {'endpoint': self.endpoint, 'allowed_ips': '10.9.9.1/32', 'latest_handshake': 0}}), patch.object(move.wg_tunnel, 'saved', lambda root: {}),
                     patch.object(move.subprocess, 'run', run), patch.object(move, 'WAITING', None), patch.object(move, 'TIMES', {'heard': None, 'asked': 0}), patch.object(move, 'closed', lambda host, port: self.shut), patch.object(move.time, 'time', lambda: self.now), patch.object(move, 'ask_old', lambda agent, host, port, report='': self.asked.append((host, port, report)) or self.answer)):
            item.start()
            self.addCleanup(item.stop)

    def tick(self, seconds=2):
        self.now += seconds
        return move.tick(self.agent, self.log.append, lambda: self.now)

    def test_goes_and_stays(self):
        self.assertFalse(self.tick())
        move.heard({'move': ORDER})
        self.assertTrue(self.tick())
        self.assertEqual((self.endpoint, self.agent.cfg['controller'], self.agent.cfg['port'], self.settings['config']['port'], self.agent.SESSION['id']), ('203.0.113.9:51999', '10.9.9.1', 9666, 9666, None))
        self.assertEqual(move.heard({'moved_here': 'other'}), '')
        self.assertIn('203.0.113.9', move.heard({'moved_here': 'm1'}))
        self.assertFalse(self.tick(9999))
        self.endpoint = '192.0.2.1:51820'  # A late packet of the old VPS.
        self.tick()
        self.assertEqual(self.endpoint, '203.0.113.9:51999')

    def test_comes_back_and_tries_again_later(self):
        move.heard({'move': ORDER})
        self.tick()
        move.WAITING = None
        self.assertFalse(self.tick(100))
        self.assertTrue(self.tick(30))
        self.assertEqual((self.endpoint, self.agent.cfg['port'], self.settings['move']['state']), ('192.0.2.1:51820', 9555, 'failed'))
        move.heard({'move': ORDER})
        self.assertFalse(self.tick(100))
        self.assertTrue(self.tick(300))
        self.assertEqual(self.endpoint, '203.0.113.9:51999')

    def test_says_what_stopped_it(self):
        self.agent.cfg['controller'], self.shut = '192.0.2.1', 'TCP 9666 đóng'
        move.heard({'move': ORDER})
        self.assertFalse(self.tick())
        self.assertEqual((self.endpoint, self.settings['move']['state']), ('192.0.2.1:51820', 'failed'))  # Never left.
        self.answer = {'state': 'approved', 'move': ORDER}
        self.tick()
        self.assertEqual(self.asked, [('192.0.2.1', 9555, 'TCP 9666 đóng')])
        self.shut = ''
        move.heard({'move': ORDER})
        self.assertTrue(self.tick(70))
        self.assertEqual(self.endpoint, '203.0.113.9:51999')
        self.tick(130)
        self.assertIn('UDP 51999', self.settings['move']['report'])

    def test_asks_outside_when_the_controller_is_silent(self):
        self.assertFalse(self.tick())
        self.assertFalse(self.tick(20))
        self.assertEqual(self.asked, [])
        self.assertFalse(self.tick(20))
        self.assertEqual(self.asked, [('192.0.2.1', 9555, '')])
        self.answer = {'state': 'finished', 'move': dict(ORDER, final=True)}
        self.assertFalse(self.tick(20))  # Not every round.
        self.assertTrue(self.tick(50))
        self.assertEqual(self.endpoint, '203.0.113.9:51999')

    def test_the_address_typed_by_the_user_wins(self):
        move.heard({'move': ORDER})
        self.tick()
        move.heard({'moved_here': 'm1'})
        with patch.object(move, 'written', lambda agent: '192.0.2.1:51820'):
            self.assertTrue(self.tick())
            self.assertFalse(self.tick())
        self.assertEqual((self.endpoint, self.agent.cfg['port'], self.settings['move']['state']), ('192.0.2.1:51820', 9555, 'back'))

    def test_public_controller_address_changes_too(self):
        self.agent.cfg['controller'] = '192.0.2.1'
        move.heard({'move': ORDER})
        self.tick()
        self.assertEqual(self.settings['config']['controller'], '203.0.113.9')

    def test_bad_orders_are_ignored(self):
        for change in ({'host': '-x; rm'}, {'port': '1'}, {'udp': 0}, {'public_key': 'x'}, {'id': None}):
            move.heard({'move': dict(ORDER, **change)})
            self.assertFalse(self.tick(), change)
        move.heard({'move': dict(ORDER, public_key='B' * 43 + '=')})  # Not the VPS of this tunnel.
        self.assertFalse(self.tick())


if __name__ == '__main__':
    unittest.main()
