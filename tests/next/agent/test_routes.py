import ipaddress
import json
import subprocess
import unittest
from unittest.mock import patch

import nas_routes
import nas_telemetry
from test_revoke_sync import load_agent

VPN = ipaddress.ip_network('10.9.9.0/24')
KEYS = [('%c' % c) * 43 + '=' for c in b'AEI']


def peers(*allowed):
    return {KEYS[i]: {'wg_ip': '10.9.9.%d' % (i + 3), 'allowed_ips': a, 'endpoint': '203.0.113.%d:5' % (i + 1)} for i, a in enumerate(allowed)}


class RouteTests(unittest.TestCase):
    def setUp(self):
        nas_routes._SAID.clear(), nas_routes._SEEN.clear()
        self.routes, self.calls, self.said = [{'dst': '10.9.9.0/24', 'protocol': 'kernel'}, {'dst': '172.30.0.0/16', 'protocol': 'boot'}], [], []

    def run_ip(self, *command):
        self.calls.append(command)
        if 'show' in command:
            return json.dumps(self.routes)
        action, net = command[3:5]
        if net == '192.168.77.0/24':
            raise subprocess.CalledProcessError(2, command)
        self.routes = [r for r in self.routes if r['dst'] != net] + ([{'dst': net, 'protocol': '187'}] if action == 'add' else [])

    def tick(self, desired, current=None, now=0):
        used = [('eth0', ipaddress.ip_network('192.168.1.0/24')), ('wgs0', VPN)]
        with patch.object(nas_routes, 'run', self.run_ip), patch.object(nas_routes.wg_tunnel, 'networks_in_use', lambda: used):
            nas_routes.tick('wgs0', desired, desired if current is None else current, VPN, self.said.append, lambda: now)

    def test_added_once_and_removed_with_the_permission(self):
        self.tick(peers('10.9.9.3/32,192.168.50.0/24'))
        self.assertIn({'dst': '192.168.50.0/24', 'protocol': '187'}, self.routes)
        self.assertEqual(self.said, ['Đã thêm route tới 192.168.50.0/24 qua wgs0'])
        before = len(self.calls)
        self.tick(peers('10.9.9.3/32,192.168.50.0/24'), now=5)
        self.assertEqual(len(self.calls), before)
        self.routes = self.routes[:2]  # The interface was made again.
        self.tick(peers('10.9.9.3/32,192.168.50.0/24'), now=40)
        self.assertEqual(len(self.routes), 3)
        self.tick(peers('10.9.9.3/32'), now=41)
        self.assertEqual([r['dst'] for r in self.routes], ['10.9.9.0/24', '172.30.0.0/16'])  # Another program's route stays.

    def test_nothing_that_could_cut_this_machine_off(self):
        good, bad = nas_routes.choose('wgs0', *[peers('10.9.9.3/32,0.0.0.0/0,192.168.1.0/25,203.0.112.0/20,10.8.0.0/15,10.20.0.0/16,1.1.1.1/32')] * 2, VPN,
                                      [('eth0', ipaddress.ip_network('192.168.1.0/24'))])
        self.assertEqual(good, {'10.20.0.0/16'})
        self.assertEqual(set(bad), {'0.0.0.0/0', '192.168.1.0/25', '203.0.112.0/20', '10.8.0.0/15', '1.1.1.1/32'})

    def test_waits_for_wireguard_and_says_a_refusal_once(self):
        self.tick(peers('10.9.9.3/32,192.168.50.0/24'), peers('10.9.9.3/32'))
        self.assertEqual(len(self.routes), 2)
        for now in (0, 40, 80):
            self.tick(peers('10.9.9.3/32,192.168.77.0/24'), now=now)
        self.assertEqual(len(self.said), 1)
        self.assertIn('192.168.77.0/24', self.said[0])


class ListTests(unittest.TestCase):
    def setUp(self):
        self.agent = load_agent()
        self.logged = []
        self.agent.log = lambda *a, **k: self.logged.append(a) if k.get('level') != 'debug' else None

    def desired(self, *allowed):
        items = [{'wg_ip': '10.9.9.%d' % (i + 3), 'public_key': KEYS[i], 'endpoint': None, 'allowed_ips': a} for i, a in enumerate(allowed)]
        self.agent.cfg['wg_ip'] = '10.9.9.2'
        return [p['allowed_ips'] for p in self.agent.build_desired({'peers': items}).values()]

    def test_one_conflict_does_not_stop_the_rest(self):
        for _ in range(2):
            self.assertEqual(self.desired('10.9.9.3/32,192.168.50.0/24', '10.9.9.4/32,192.168.50.0/24,192.168.60.0/24', '10.9.9.5/32,10.9.9.3/32'),
                             ['10.9.9.3/32,192.168.50.0/24', '10.9.9.4/32,192.168.60.0/24', '10.9.9.5/32'])
        self.assertEqual([a[0] for a in self.logged], ['ROUTE CONFLICT'] * 2)
        self.assertIn('10.9.9.4 đã thuộc về 10.9.9.3', nas_telemetry.describe(*self.logged[0]))

    def test_smaller_network_inside_a_larger_one(self):
        self.assertEqual(self.desired('10.9.9.3/32,192.168.0.0/16', '10.9.9.4/32,192.168.50.0/24'), ['10.9.9.3/32,192.168.0.0/16', '10.9.9.4/32,192.168.50.0/24'])

    def test_reason_of_a_refused_list_is_shown(self):
        self.assertIn('AllowedIPs: 1.2.3', nas_telemetry.describe('EXPORT INVALID', 'invalid peer AllowedIPs: 1.2.3'))


if __name__ == '__main__':
    unittest.main()
