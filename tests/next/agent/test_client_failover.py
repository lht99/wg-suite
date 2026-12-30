"""The client moves its Internet to the VPS when the direct way to the exit gateway dies, and back when it recovers.

No real WireGuard: `dump` (handshake and traffic), `connects` (the probe out to the Internet) and the interface list are
pretended, and `use` only applies the resulting configuration to the record, so the decision is tested on its own."""
import threading
import time
import unittest
from unittest.mock import patch

import nas_client

VPS = 'V' * 43 + '='
GW = 'G' * 43 + '='


def base(failover=True):
    return {'address': '10.9.9.5', 'network': '10.9.9.0/24', 'label': 'PC', 'dns': '', 'missing': [], 'failover': failover, 'peers': [
        {'wg_ip': '10.9.9.1', 'label': 'VPS', 'public_key': VPS, 'endpoint': 'vpn.example:51820', 'allowed_ips': ['10.9.9.0/24'], 'keepalive': 25, 'live': True, 'internet': False, 'lan': [], 'lan_port': 0},
        {'wg_ip': '10.9.9.2', 'label': 'NAS', 'public_key': GW, 'endpoint': '203.0.113.9:40001', 'allowed_ips': ['10.9.9.2/32', '0.0.0.0/0'], 'keepalive': 2, 'live': True, 'internet': True, 'lan': [], 'lan_port': 0}]}


def a_client(failover_perm=True):
    c = nas_client.Client.__new__(nas_client.Client)
    c.label, c.log = 'wgc0', lambda *a, **k: None
    c.lock, c.stopping, c.wake = threading.RLock(), threading.Event(), threading.Event()
    c.data = {'vps': VPS, 'config': base(failover_perm), 'private': 'x', 'on': True}
    c.base, c.state = c.data['config'], 'ok'
    c.failover, c.failover_at, c.failover_why, c.failover_hs, c.direct_ok = False, 0, '', 0, 0
    c.use = lambda new: setattr(c, 'base', new) or c.data.update(config=c._effective(new))  # No WireGuard: just apply.
    return c


def ips(config, key):
    return next(p['allowed_ips'] for p in config['peers'] if p['public_key'] == key)


class FailoverTests(unittest.TestCase):
    def test_effective_moves_the_internet_to_the_vps_and_keeps_the_gateway_reachable(self):
        c = a_client()
        c.failover = True
        eff = c._effective(c.base)
        self.assertIn('0.0.0.0/0', ips(eff, VPS))
        self.assertEqual(ips(eff, GW), ['10.9.9.2/32'])  # Only its own address, so the direct punch goes on.

    def test_without_permission_the_configuration_is_left_alone(self):
        c = a_client(failover_perm=False)
        c.failover = True
        self.assertEqual(c._effective(c.base), c.base)  # No permission: nothing moves, even while failing over.

    def test_a_dead_direct_way_fails_over_and_a_fresh_handshake_brings_it_back(self):
        c = a_client()
        seen = {'rx': 1000, 'hs': 0}  # No handshake yet, traffic flat.
        with patch.object(nas_client, 'dump', lambda name: {GW: {'transfer_rx': seen['rx'], 'latest_handshake': seen['hs']}}), \
                patch.object(nas_client.wg_tunnel, 'interfaces', lambda: ['wgc0']):
            rx, grew, moment = {}, {}, 100.0
            with patch.object(nas_client, 'connects', lambda *a, **k: False):  # The Internet cannot be reached directly.
                for _ in range(6):
                    c.decide(rx, grew, moment)
                    moment += nas_client.EXIT_EVERY
            self.assertTrue(c.failover)
            self.assertEqual(ips(c.data['config'], GW), ['10.9.9.2/32'])
            self.assertIn('0.0.0.0/0', ips(c.data['config'], VPS))
            seen['hs'], seen['rx'] = int(time.time()), 2000  # The punch is back: a new handshake and traffic.
            with patch.object(nas_client, 'connects', lambda *a, **k: True):
                for _ in range(8):
                    seen['rx'] += 100
                    c.decide(rx, grew, moment)
                    moment += nas_client.EXIT_EVERY
            self.assertFalse(c.failover)
            self.assertIn('0.0.0.0/0', ips(c.data['config'], GW))  # The Internet is back on the gateway.

    def test_a_manual_switch_to_the_vps_during_failover_is_honoured(self):
        """The admin moves the Internet onto the VPS directly while the device is failing over: the new configuration is
        applied as given and the now-pointless failover state is dropped."""
        c = a_client()
        c.failover = True
        direct = base()
        direct['peers'][1]['allowed_ips'], direct['peers'][1]['internet'] = ['10.9.9.2/32'], False
        direct['peers'][0]['allowed_ips'] = ['10.9.9.0/24', '0.0.0.0/0']  # The VPS carries the Internet itself now.
        self.assertEqual(c._effective(direct), direct)  # No exit gateway to move: left exactly as the Controller gave it.
        c.use(direct)
        with patch.object(nas_client, 'dump', lambda name: {}), patch.object(nas_client.wg_tunnel, 'interfaces', lambda: ['wgc0']):
            c.decide({}, {}, 100.0)
        self.assertFalse(c.failover)

    def test_an_offline_gateway_does_not_flap(self):
        """A gateway that stays down never produces a fresh handshake, so the Internet stays on the VPS without flapping."""
        c = a_client()
        seen = {'rx': 1000, 'hs': 0}
        with patch.object(nas_client, 'dump', lambda name: {GW: {'transfer_rx': seen['rx'], 'latest_handshake': seen['hs']}}), \
                patch.object(nas_client.wg_tunnel, 'interfaces', lambda: ['wgc0']), \
                patch.object(nas_client, 'connects', lambda *a, **k: False):
            rx, grew, moment = {}, {}, 100.0
            flips = []
            real = c.flip
            c.flip = lambda on, gw, why, moment=None: flips.append(on) or real(on, gw, why, moment)
            for _ in range(40):  # Over two minutes of a dead, silent gateway.
                c.decide(rx, grew, moment)
                moment += nas_client.EXIT_EVERY
            self.assertEqual(flips, [True])  # Failed over once, then stayed: no flapping.
            self.assertTrue(c.failover)


class ManualRouteTests(unittest.TestCase):
    """A manual route a user adds on the client sends a range to a chosen peer; the Controller's sync never erases it."""
    def a(self):
        c = a_client()
        c.save = lambda **ch: c.data.update(ch)
        return c

    def test_a_route_goes_to_the_chosen_peer_and_off_the_others(self):
        c = self.a()
        c.base['peers'][0]['allowed_ips'] = ['10.9.9.0/24', '1.2.3.0/24']  # the Controller gave this range to the VPS
        c.add_route('1.2.3.0/24', GW)
        eff = c._effective(c.base)
        self.assertIn('1.2.3.0/24', ips(eff, GW))
        self.assertNotIn('1.2.3.0/24', ips(eff, VPS))

    def test_the_route_survives_a_fresh_sync(self):
        c = self.a()
        c.add_route('1.2.3.0/24', GW)
        self.assertIn('1.2.3.0/24', ips(c._effective(base()), GW))  # a new config from the Controller still gets it

    def test_a_peer_without_permission_is_refused(self):
        c = self.a()
        with self.assertRaises(ValueError):
            c.add_route('1.2.3.0/24', 'Z' * 43 + '=')

    def test_the_vpn_range_is_refused(self):
        c = self.a()
        with self.assertRaises(ValueError):
            c.add_route('10.9.9.0/24', GW)

    def test_remove_takes_it_off(self):
        c = self.a()
        c.add_route('1.2.3.0/24', GW)
        c.remove_route('1.2.3.0/24')
        self.assertNotIn('1.2.3.0/24', ips(c._effective(base()), GW))

    def test_a_route_to_a_vanished_peer_is_held_and_flagged(self):
        c = self.a()
        c.data['manual'] = [{'network': '1.2.3.0/24', 'key': GW, 'wg_ip': '10.9.9.2'}]
        only_vps = base()
        only_vps['peers'] = only_vps['peers'][:1]
        c.base = only_vps
        self.assertNotIn('1.2.3.0/24', ips(c._effective(only_vps), VPS))  # not forced onto another peer
        self.assertEqual(c.routes_view()['routes'][0]['state'], 'gone')

    def test_the_peer_choices_are_the_current_peers(self):
        c = self.a()
        self.assertEqual({p['key'] for p in c.routes_view()['peers']}, {VPS, GW})


class PortTests(unittest.TestCase):
    """The WireGuard port of a client is set here on the machine, never from the Controller."""
    def a(self):
        c = a_client()
        c.save = lambda **ch: c.data.update(ch)
        return c

    def test_setting_a_port_puts_listenport_in_the_file(self):
        c = self.a()
        c.set_listen_port('51820')
        self.assertIn('ListenPort = 51820', nas_client.text('k', c._effective(c.base)))

    def test_clearing_the_port_removes_it(self):
        c = self.a()
        c.set_listen_port('51820')
        c.set_listen_port('')
        self.assertNotIn('ListenPort', nas_client.text('k', c._effective(c.base)))

    def test_a_bad_port_is_refused(self):
        c = self.a()
        with self.assertRaises(ValueError):
            c.set_listen_port('80')
        with self.assertRaises(ValueError):
            c.set_listen_port('abc')

    def test_a_port_change_needs_a_restart(self):
        c = self.a()
        old = c._effective(c.base)
        c.data['listen_port'] = 51820
        self.assertTrue(nas_client.needs_restart(old, c._effective(c.base)))


if __name__ == '__main__':
    unittest.main()
