"""Networks that are set by hand on the agent, beside those of the Controller."""
import ipaddress
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import nas_manual
import nas_routes
import store
from modules.planner import compare_peer

NAS, PC, VPS = 'N' * 43 + '=', 'P' * 43 + '=', 'V' * 43 + '='
VPN, LAN = ipaddress.ip_network('10.9.9.0/24'), '11.11.11.0/25'


def given(nas='10.9.9.2/32', pc='10.9.9.5/32'):
    return {NAS: {'public_key': NAS, 'wg_ip': '10.9.9.2', 'name': 'NAS', 'allowed_ips': nas, 'endpoint': None, 'persistent_keepalive': 25},
            PC: {'public_key': PC, 'wg_ip': '10.9.9.5', 'name': 'PC', 'allowed_ips': pc, 'endpoint': None, 'persistent_keepalive': 25}}


class ManualTests(unittest.TestCase):
    def setUp(self):
        self.kept, self.said, self.calls, self.system = {}, [], [], []
        self.wg = {k: dict(p, latest_handshake=0) for k, p in given().items()}
        self.wg[VPS] = {'public_key': VPS, 'allowed_ips': '10.9.9.0/24,172.20.0.0/16', 'endpoint': '203.0.113.9:51820', 'persistent_keepalive': 25}
        for item in (patch.multiple(store, setting=lambda k, d=None: self.kept.get(k, d), put=self.kept.__setitem__, snapshot=lambda: ([], [])),
                     patch.object(nas_manual.wg_tunnel, 'networks_in_use', lambda: [('eth0', ipaddress.ip_network('192.168.1.0/24')), ('wgs0', VPN)]),
                     patch.object(nas_routes, 'apply', self.apply_routes)):
            item.start()
            self.addCleanup(item.stop)
        for state in (nas_manual._STATE, nas_manual._GIVEN, nas_manual._LEFT, nas_routes._SAID, nas_routes._SEEN):
            state.clear()
        self.agent = SimpleNamespace(cfg={'interface': 'wgs0'}, MANAGED_NETWORK=VPN, _GIVEN=given(), _LAST_DESIRED=None, dump=lambda name: {k: dict(p) for k, p in self.wg.items()},
                                     recent=lambda name, read: read(name), compare_peer=compare_peer, apply=self.apply, REPORT=threading.Event())

    def apply_routes(self, name, wanted):
        added, removed = sorted(wanted - set(self.system)), sorted(set(self.system) - wanted)
        self.system = sorted(wanted)
        return added, removed, []

    def apply(self, name, result):
        for p in result['update']:
            self.calls.append(p['wg_ip'])
            moving = set(p['allowed_ips'].split(','))
            for key, other in self.wg.items():  # WireGuard gives a network to the last one that asks for it.
                other['allowed_ips'] = ','.join(n for n in other['allowed_ips'].split(',') if key == p['public_key'] or n not in moving)
            self.wg[p['public_key']]['allowed_ips'] = p['allowed_ips']

    def add(self, network, key=NAS):
        line = nas_manual.add(self.agent, {'network': network, 'key': key})
        nas_manual.use(self.agent, self.said.append)
        return line

    def rows(self):
        return [(r['network'], r['peer'], r['state'], r['wanted']) for r in nas_manual.view('wgs0', self.agent._GIVEN, self.agent.dump('wgs0'))]

    def controller(self, **allowed):
        """A new list, as sync() takes it."""
        self.agent._GIVEN = given(**allowed)
        nas_manual.use(self.agent, self.said.append)

    def nets(self, key):
        return set(self.wg[key]['allowed_ips'].split(','))

    def test_used_at_once_and_removed(self):
        self.assertIn('11.11.11.0/25 qua 10.9.9.2', self.add('11.11.11.11/25'))  # The network of that address.
        self.assertTrue(self.agent.REPORT.is_set())  # The Controller hears it at once.
        self.assertEqual((self.nets(NAS), self.system, self.rows()), ({'10.9.9.2/32', LAN}, [LAN], [(LAN, '10.9.9.2', 'on', '')]))
        self.assertEqual(nas_manual.own()[NAS], {LAN})
        self.assertEqual(nas_manual.own().get(PC), None)
        nas_manual.remove(self.agent, {'network': LAN})
        nas_manual.use(self.agent, self.said.append)
        self.assertEqual((self.nets(NAS), self.system, self.rows()), ({'10.9.9.2/32'}, [], []))
        self.assertEqual(nas_manual.own()[NAS], {LAN})  # An older reading of WireGuard may still show it.
        with self.assertRaises(ValueError):
            nas_manual.remove(self.agent, {'network': LAN})

    def test_controller_gives_the_same(self):
        self.add('11.11.11.11')
        self.controller(nas='10.9.9.2/32,11.11.11.11/32')
        self.assertEqual(self.rows(), [('11.11.11.11/32', '10.9.9.2', 'same', '')])
        self.assertEqual(nas_manual.own()[NAS], set())  # Now it is an order of the Controller and reported as one.
        self.assertEqual(self.nets(NAS), {'10.9.9.2/32', '11.11.11.11/32'})
        self.controller()  # Taken back there: the one set by hand stays.
        self.assertEqual((self.rows()[0][2], self.system), ('on', ['11.11.11.11/32']))

    def test_controller_gives_it_to_another(self):
        self.add('11.11.11.11')
        self.controller(pc='10.9.9.5/32,11.11.11.11/32,192.168.60.0/24')
        self.assertEqual(self.rows(), [('11.11.11.11/32', '10.9.9.2', 'other', '10.9.9.5')])
        self.assertEqual((self.nets(NAS), self.nets(PC)), ({'10.9.9.2/32', '11.11.11.11/32'}, {'10.9.9.5/32', '192.168.60.0/24'}))
        nas_manual.remove(self.agent, {'network': '11.11.11.11/32'})  # Then the order of the Controller counts.
        nas_manual.use(self.agent, self.said.append)
        self.assertEqual((self.nets(NAS), '11.11.11.11/32' in self.nets(PC), self.calls[-2:]), ({'10.9.9.2/32'}, True, ['10.9.9.2', '10.9.9.5']))

    def test_smaller_and_larger(self):
        self.controller(pc='10.9.9.5/32,11.11.11.0/24')
        self.add('11.11.11.11')
        self.assertIn('nằm trong dải 11.11.11.0/24 của 10.9.9.5', nas_manual.view('wgs0', self.agent._GIVEN, self.wg)[0]['detail'])
        self.assertEqual((self.nets(NAS), self.nets(PC)), ({'10.9.9.2/32', '11.11.11.11/32'}, {'10.9.9.5/32', '11.11.11.0/24'}))

    def test_what_is_refused(self):
        self.add('11.11.11.11')
        for network, key, word in (('x', NAS, 'không phải IP'), ('::1', NAS, 'IPv4'), ('10.9.9.7', NAS, 'mạng VPN'), ('0.0.0.0/0', NAS, 'trùng với mạng VPN'), ('8.0.0.0/7', NAS, 'quá rộng' ),
                                   ('192.168.1.0/28', NAS, 'eth0'), ('203.0.113.0/24', NAS, 'công khai'), ('11.11.11.11/32', PC, 'đã có trong danh sách'), ('172.20.0.0/16', NAS, 'peer khác'), ('11.0.0.0/24', VPS, 'chọn máy'), ('1.1.1.1', NAS, '1.1.1.1')):
            with self.assertRaisesRegex(ValueError, word):
                nas_manual.add(self.agent, {'network': network, 'key': key})
        self.agent._GIVEN = None
        with self.assertRaisesRegex(ValueError, 'chưa nhận danh sách'):
            nas_manual.add(self.agent, {'network': '12.0.0.0/24', 'key': NAS})
        self.assertEqual(len(self.kept[nas_manual.SETTING]), 1)

    def test_peer_that_left_and_a_route_that_is_refused(self):
        self.add('11.11.11.11')
        self.agent._GIVEN = {PC: given(pc='10.9.9.5/32,11.11.11.11/32')[PC]}
        merged = nas_manual.merge(self.agent._GIVEN, lambda: self.wg)
        self.assertEqual(self.rows(), [('11.11.11.11/32', '10.9.9.2', 'gone', '')])
        self.assertIn('11.11.11.11/32', merged[PC]['allowed_ips'])  # Nobody holds it, so the Controller has its way.
        self.controller()
        nas_routes._SAID['wgs0'] = {'11.11.11.11/32': 'hệ điều hành từ chối'}
        row = nas_manual.view('wgs0', self.agent._GIVEN, self.wg)[0]
        self.assertEqual((row['state'], row['detail']), ('blocked', 'hệ điều hành từ chối'))

    def test_nothing_set_changes_nothing(self):
        desired = given()
        self.assertIs(nas_manual.merge(desired, lambda: 1 / 0), desired)
        self.assertEqual((nas_manual.own(), self.rows()), ({}, []))


if __name__ == '__main__':
    unittest.main()
