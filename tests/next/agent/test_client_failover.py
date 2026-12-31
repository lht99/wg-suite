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

    def test_primary_remains_preferred_and_never_probes_backups(self):
        from modules import gateway_fallback as gf
        c = a_client()
        seen = {GW: {'latest_handshake': int(time.time())}}
        with patch.object(gf, 'ping_ms', return_value=90), patch.object(gf, 'internet', return_value=True) as internet, patch.object(gf, 'best') as best:
            for moment in range(100, 140, 4):
                gf.decide(c, {}, {}, moment, seen, c.base['peers'][1], 20, 15)
            self.assertFalse(c.failover)
            best.assert_not_called()
            self.assertTrue(all(call.args[1]['public_key'] == GW for call in internet.call_args_list))

    def test_lowest_usable_backup_then_next_then_vps_and_primary_recovery(self):
        from modules import gateway_fallback as gf
        c = a_client()
        primary = c.base['peers'][1]
        for key, ip in [('A' * 43 + '=', '10.9.9.3'), ('B' * 43 + '=', '10.9.9.4'), ('C' * 43 + '=', '10.9.9.6')]:
            c.base['peers'].append(dict(primary, public_key=key, wg_ip=ip, internet=False, allowed_ips=[ip + '/32']))
        c.base['backup_exits'] = ['10.9.9.3', '10.9.9.4']  # C has no exit permission.
        a, b, unauthorized = [p['public_key'] for p in c.base['peers'][2:]]
        seen = {p['public_key']: {'latest_handshake': int(time.time())} for p in c.base['peers']}
        latency = {'10.9.9.2': 10, '10.9.9.3': 5, '10.9.9.4': 18, '10.9.9.6': 1}
        working = {b}
        with patch.object(gf, 'ping_ms', side_effect=lambda ip: latency[ip]) as ping, patch.object(gf, 'internet', side_effect=lambda client, peer, current: peer['public_key'] in working):
            for moment in (100, 104, 108):
                gf.decide(c, {}, {}, moment, seen, primary, 20, 15)
            self.assertEqual(c.exit_key, b)  # A is faster but has no Internet.
            self.assertIn('10.9.9.2/32', ips(c.data['config'], GW))
            self.assertNotIn('0.0.0.0/0', ips(c.data['config'], GW))
            self.assertIn('0.0.0.0/0', ips(c.data['config'], b))
            self.assertNotIn('10.9.9.6', [call.args[0] for call in ping.call_args_list])
            working.clear()
            for moment in (124, 128, 132):
                gf.decide(c, {}, {}, moment, seen, primary, 20, 15)
            self.assertEqual(c.exit_key, VPS)
            working.add(GW)
            for moment in (148, 152, 156, 160):
                gf.decide(c, {}, {}, moment, seen, primary, 20, 15)
            self.assertTrue(c.failover)  # Recovery must be stable for 20 seconds.
            gf.decide(c, {}, {}, 168, seen, primary, 20, 15)
            self.assertFalse(c.failover)
            self.assertIn('0.0.0.0/0', ips(c.data['config'], GW))

    def test_healthy_backup_does_not_switch_for_small_ping_changes(self):
        from modules import gateway_fallback as gf
        c = a_client()
        primary = c.base['peers'][1]
        backup = dict(primary, public_key='A' * 43 + '=', wg_ip='10.9.9.3', internet=False, allowed_ips=['10.9.9.3/32'])
        c.base['peers'].append(backup)
        c.base['backup_exits'] = ['10.9.9.3']
        c.flip(True, primary, 'lỗi', 100, target=backup, ms=15)
        seen = {p['public_key']: {'latest_handshake': int(time.time())} for p in c.base['peers']}
        with patch.object(gf, 'ping_ms', return_value=15), patch.object(gf, 'internet', side_effect=lambda client, peer, current: peer != primary), patch.object(gf, 'best') as best:
            for moment in range(120, 160, 4):
                gf.decide(c, {}, {}, moment, seen, primary, 20, 15)
            best.assert_not_called()
            self.assertEqual(c.exit_key, backup['public_key'])

    def test_probe_restores_allowed_ips_after_failure(self):
        from modules import gateway_fallback as gf
        c = a_client()
        c.save = lambda **changes: c.data.update(changes)
        primary = c.base['peers'][1]
        with patch.object(gf, 'set_allowed') as change, patch.object(gf, 'counters', return_value=(0, 0)), patch.object(gf.socket, 'create_connection', side_effect=OSError):
            self.assertFalse(gf.internet(c, primary, VPS))
        self.assertEqual(change.call_args_list[0].args[2][-2:], ['1.1.1.1/32', '8.8.8.8/32'])
        self.assertEqual(change.call_args_list[1].args[2], primary['allowed_ips'])
        self.assertIsNone(c.data['probe_restore'])

    def test_old_handshake_and_flapping_recovery_do_not_return_early(self):
        from modules import gateway_fallback as gf
        c = a_client()
        primary = c.base['peers'][1]
        c.flip(True, primary, 'lỗi', 100)
        seen = {GW: {'latest_handshake': int(time.time())}}
        with patch.object(gf, 'ping_ms', return_value=5), patch.object(gf, 'internet', return_value=True) as internet:
            for moment in (120, 124):
                gf.decide(c, {}, {}, moment, seen, primary, 20, 15)
            internet.return_value = False
            gf.decide(c, {}, {}, 128, seen, primary, 20, 15)
            internet.return_value = True
            for moment in (132, 136, 140, 144, 148):
                gf.decide(c, {}, {}, moment, seen, primary, 20, 15)
            self.assertTrue(c.failover)
            gf.decide(c, {}, {}, 152, seen, primary, 20, 15)
            self.assertFalse(c.failover)
        c.flip(True, primary, 'lỗi', 160)
        with patch.object(gf, 'ping_ms') as ping, patch.object(gf, 'internet') as internet:
            gf.decide(c, {}, {}, 180, {GW: {'latest_handshake': 0}}, primary, 20, 15)
            ping.assert_not_called()
            internet.assert_not_called()

    def test_a_manual_switch_to_the_vps_during_failover_is_honoured(self):
        c = a_client()
        c.failover = True
        direct = base()
        direct['peers'][1]['allowed_ips'], direct['peers'][1]['internet'] = ['10.9.9.2/32'], False
        direct['peers'][0]['allowed_ips'] = ['10.9.9.0/24', '0.0.0.0/0']
        self.assertEqual(c._effective(direct), direct)
        c.use(direct)
        with patch.object(nas_client.wg_tunnel, 'interfaces', lambda: ['wgc0']):
            c.decide({}, {}, 100.0)
        self.assertFalse(c.failover)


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
