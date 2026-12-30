import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import wg_tunnel as tunnel


class Machine:
    """Interfaces of a pretend computer."""
    def __init__(self, fail=''):
        self.links, self.fail = {'wg0': {'address': '100.100.100.1/24', 'public': 'other'}}, fail

    def __call__(self, *cmd):
        if self.fail and self.fail in cmd:
            raise subprocess.CalledProcessError(1, cmd, stderr='[#] ip link add\nRTNETLINK answers: refused\n[#] ip link delete')
        if cmd[0] == 'wg-quick':
            path = Path(cmd[2])
            if cmd[1] == 'down':
                del self.links[path.stem]
            else:
                values = dict(l.split(' = ', 1) for l in path.read_text().split('[Peer]')[0].splitlines() if ' = ' in l)
                self.links[path.stem] = {'address': values['Address'], 'public': tunnel.public_key(values['PrivateKey'])}
        elif cmd[:2] == ('wg', 'set'):
            self.sets = getattr(self, 'sets', []) + [cmd[2:]]
        elif cmd[:3] == ('wg', 'show', 'interfaces'):
            return ' '.join(self.links)
        elif cmd[:2] == ('wg', 'show'):
            return self.links[cmd[2]]['public'] + '\n'
        elif 'show' in cmd:
            return json.dumps([{'ifname': n, 'addr_info': [{'local': l['address'].split('/')[0], 'prefixlen': 24}]} for n, l in self.links.items()])
        return ''


class TunnelTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def machine(self, **options):
        machine = Machine(**options)
        item = patch.object(tunnel, 'run', machine)
        item.start()
        self.addCleanup(item.stop)
        return machine

    def test_keys(self):
        import base64
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        for _ in range(5):
            private = tunnel.new_key()
            other = X25519PrivateKey.from_private_bytes(base64.b64decode(private)).public_key().public_bytes_raw()
            self.assertEqual(base64.b64decode(tunnel.public_key(private)), other)
        raw = base64.b64decode(tunnel.new_key())
        self.assertEqual((len(raw), raw[0] & 7, raw[31] & 192), (32, 0, 64))
        self.assertFalse(tunnel.valid_key('x') or tunnel.valid_key(None))

    def test_create_restore_delete(self):
        machine = self.machine()
        name = tunnel.create(self.folder, '10.66.0.2/24', peers=[{'public_key': 'P', 'allowed_ips': '10.66.0.1/32', 'endpoint': 'v:51820'}])
        self.assertEqual(name, 'wgs0')
        public = machine.links[name]['public']
        del machine.links[name]  # Reboot.
        self.assertEqual(tunnel.restore(self.folder), ['wgs0'])
        self.assertEqual(machine.links[name], {'public': public, 'address': '10.66.0.2/24'})
        self.assertEqual(tunnel.restore(self.folder), [])
        with self.assertRaises(tunnel.Failed):
            tunnel.delete(self.folder, 'wg0')
        machine.links[name]['public'] = 'somebody else'
        with self.assertRaises(tunnel.Failed):
            tunnel.delete(self.folder, name)
        machine.links[name]['public'] = public
        tunnel.delete(self.folder, name)
        self.assertEqual((list(machine.links), tunnel.saved(self.folder)), (['wg0'], {}))

    def test_create_with_a_given_port_is_fixed(self):
        self.machine()
        seen, claimed = [], []
        with patch.object(tunnel, 'port_changed', lambda name, port: seen.append((name, port))), \
                patch.object(tunnel, 'claim_port', lambda port: claimed.append(port)):
            tunnel.create(self.folder, '10.66.0.3/24', listen_port=51840)
        self.assertEqual((claimed, seen), ([51840], [('wgs0', 51840)]))  # Reserved before/after, at creation.
        self.assertFalse(tunnel.auto_port(tunnel.saved(self.folder)['wgs0']))  # A given port is fixed (no auto mark).

    def test_create_without_a_port_is_auto(self):
        self.machine()
        tunnel.create(self.folder, '10.66.0.4/24')  # No port given.
        self.assertTrue(tunnel.auto_port(tunnel.saved(self.folder)['wgs0']))

    def test_an_old_tunnel_without_a_mark_is_treated_as_fixed(self):
        self.machine()
        tunnel.create(self.folder, '10.66.0.5/24')
        path = tunnel.saved(self.folder)['wgs0']
        tunnel.keep.write_tunnel(path, '\n'.join(l for l in tunnel.keep.read_tunnel(path).splitlines() if l != tunnel.AUTOPORT) + '\n')
        self.assertFalse(tunnel.auto_port(path))  # No mark → fixed, so it will only be reported, never moved.

    def test_free_udp_avoids_taken_ports(self):
        with patch.object(tunnel, 'udp_free', lambda port: True):
            self.assertNotIn(tunnel.free_udp(first=51820, taken={51820, 51821}), {51820, 51821})

    def test_free_udp_shuffle_does_not_prefer_the_usual_range(self):
        with patch.object(tunnel, 'udp_free', lambda port: True):
            picks = {tunnel.free_udp(taken=(), shuffle=True) for _ in range(8)}
        self.assertFalse(picks <= set(range(51820, 52020)))  # At least one pick is outside the usual range.

    def test_change_port_checks_free_before_reserving_and_clears_auto(self):
        self.machine()
        tunnel.create(self.folder, '10.66.0.2/24')  # Auto.
        path, order = tunnel.saved(self.folder)['wgs0'], []
        real_run = tunnel.run
        def run(*cmd):
            if cmd[:3] == ('wg', 'set', 'wgs0'):
                order.append('bind')
            return real_run(*cmd)
        with patch.object(tunnel, 'claim_port', lambda port: order.append('claim')), \
                patch.object(tunnel, 'udp_free', lambda port: order.append('free') or True), patch.object(tunnel, 'run', run):
            tunnel.change_port(self.folder, 'wgs0', 51901)  # Deliberate: clears the auto mark.
        self.assertEqual(order[:3], ['free', 'claim', 'bind'])  # Checked free, then reserved, then bound.
        self.assertEqual(tunnel.listen_port(path), 51901)
        self.assertFalse(tunnel.auto_port(path))

    def test_change_port_to_an_occupied_port_reserves_nothing(self):
        self.machine()
        tunnel.create(self.folder, '10.66.0.2/24')
        claimed = []
        with patch.object(tunnel, 'claim_port', lambda port: claimed.append(port)), \
                patch.object(tunnel, 'udp_free', lambda port: False):  # 51901 is held by another program.
            with self.assertRaises(tunnel.Failed):
                tunnel.change_port(self.folder, 'wgs0', 51901)
        self.assertEqual(claimed, [])  # No stray reservation written for someone else's port.

    def test_restore_moves_off_an_occupied_auto_port(self):
        machine = self.machine()
        tunnel.create(self.folder, '10.66.0.9/24')  # Auto port: the agent may move it.
        path = tunnel.saved(self.folder)['wgs0']
        port = tunnel.listen_port(path)
        del machine.links['wgs0']
        held, real_quick, said = {port}, tunnel.quick, []

        def quick(action, p):
            if action == 'up' and tunnel.listen_port(p) in held:
                raise tunnel.Failed('bind refused')
            if action == 'down' and p.stem not in machine.links:
                return ''
            return real_quick(action, p)
        with patch.object(tunnel, 'quick', quick), patch.object(tunnel, 'udp_free', lambda pt: pt not in held), patch.object(tunnel, 'say', said.append):
            self.assertEqual(tunnel.restore(self.folder), ['wgs0'])
        self.assertNotEqual(tunnel.listen_port(path), port)  # Moved off the occupied port.
        self.assertTrue(tunnel.auto_port(path))  # Still an auto port after the move.
        self.assertIn('wgs0', machine.links)
        self.assertTrue(said and 'chuyển sang' in said[0])

    def test_restore_reports_an_occupied_fixed_port_without_moving(self):
        machine = self.machine()
        tunnel.create(self.folder, '10.66.0.9/24', listen_port=51820)  # Fixed.
        path = tunnel.saved(self.folder)['wgs0']
        del machine.links['wgs0']
        with patch.object(tunnel, 'quick', lambda a, p: '' if a == 'down' else (_ for _ in ()).throw(tunnel.Failed('bind refused'))), \
                patch.object(tunnel, 'udp_free', lambda pt: pt != 51820), patch.object(tunnel, 'port_holder', lambda pt: 'ABC (PID 9)'):
            with self.assertRaisesRegex(tunnel.Failed, 'cố định'):
                tunnel.restore(self.folder)
        self.assertEqual(tunnel.listen_port(path), 51820)  # Unchanged: a fixed port is never moved.
        self.assertFalse(tunnel.auto_port(path))

    def test_restore_reclaims_the_same_port(self):
        machine = self.machine()
        tunnel.create(self.folder, '10.66.0.9/24', listen_port=51820)
        del machine.links['wgs0']  # Reboot: the port is held so the bind is refused.
        held, real_quick, said = {51820}, tunnel.quick, []

        def quick(action, path):
            if action == 'up' and tunnel.listen_port(path) in held:
                raise tunnel.Failed('bind refused')
            if action == 'down' and path.stem not in machine.links:
                return ''
            return real_quick(action, path)
        with patch.object(tunnel, 'quick', quick), patch.object(tunnel, 'reclaim_port', held.discard), \
                patch.object(tunnel, 'udp_free', lambda port: port not in held), patch.object(tunnel, 'say', said.append):
            self.assertEqual(tunnel.restore(self.folder), ['wgs0'])
        self.assertEqual(tunnel.listen_port(tunnel.saved(self.folder)['wgs0']), 51820)  # Reclaimed; no move.
        self.assertIn('wgs0', machine.links)
        self.assertTrue(said and 'đòi lại' in said[0])

    def test_restore_passes_a_real_failure_through(self):
        machine = self.machine()
        tunnel.create(self.folder, '10.66.0.9/24', listen_port=51820)
        del machine.links['wgs0']
        with patch.object(tunnel, 'quick', lambda *a: (_ for _ in ()).throw(tunnel.Failed('cấu hình sai'))), \
                patch.object(tunnel, 'udp_free', lambda port: True):  # The port is free, so the trouble is not the port.
            with self.assertRaisesRegex(tunnel.Failed, 'cấu hình sai'):
                tunnel.restore(self.folder)

    def test_refuses_a_network_in_use(self):
        self.machine()
        with self.assertRaisesRegex(tunnel.Failed, 'wg0'):
            tunnel.create(self.folder, '100.100.100.9/24')

    def test_clears_a_leftover_then_creates(self):
        import ipaddress
        machine = self.machine()
        machine.links['wgs9'] = {'address': '10.66.0.1/24', 'public': 'leftover'}  # A removed tunnel left its address behind.
        self.assertFalse(tunnel.free_overlap(ipaddress.ip_network('10.66.0.0/24')))  # Default hook clears nothing (not Windows).
        def free(network):
            machine.links.pop('wgs9', None)  # Windows would remove the orphan WireGuard adapter here.
            return True
        with patch.object(tunnel, 'free_overlap', free):
            self.assertEqual(tunnel.create(self.folder, '10.66.0.2/24'), 'wgs0')
        self.assertNotIn('wgs9', machine.links)

    def test_rules_follow_the_interface(self):
        machine, calls = self.machine(), []
        with patch.object(tunnel.wg_forward, 'ensure', lambda n, net, relay=False: calls.append(('ensure', n, str(net)))), \
                patch.object(tunnel.wg_forward, 'remove', lambda n, net: calls.append(('remove', n, str(net)))):
            tunnel.create(self.folder, '10.66.0.1/24', forward=True)
            tunnel.create(self.folder, '10.67.0.1/24')
            machine.links.clear()
            tunnel.restore(self.folder)
            tunnel.delete(self.folder, 'wgs0')
            tunnel.delete(self.folder, 'wgs1')
        self.assertEqual(calls, [(a, 'wgs0', '10.66.0.0/24') for a in ('ensure', 'ensure', 'remove')])

    def test_relay_is_kept_in_the_file(self):
        machine, calls = self.machine(), []
        note = lambda word: lambda n, net, *more, **named: calls.append((word, n, *more, *named.items()))
        with patch.object(tunnel.wg_forward, 'ensure', note('ensure')), patch.object(tunnel.wg_forward, 'remove', note('remove')), patch.object(tunnel.wg_forward, 'enabled', lambda: True):
            tunnel.create(self.folder, '10.66.0.1/24', forward=True)
            tunnel.create(self.folder, '10.67.0.1/24')
            path = lambda name: tunnel.saved(self.folder)[name]
            self.assertEqual((tunnel.relayed(path('wgs0')), tunnel.relayed(path('wgs1'))), (False, None))
            before = tunnel.keep.read_tunnel(path('wgs0'))
            tunnel.set_relay(self.folder, 'wgs0', True)
            tunnel.set_relay(self.folder, 'wgs0', True)
            self.assertEqual((tunnel.relayed(path('wgs0')), tunnel.keep.read_tunnel(path('wgs0')).count(tunnel.RELAY)), (True, 1))
            self.assertIsNotNone(tunnel.forwarded(path('wgs0')))
            calls.clear()
            tunnel.restore(self.folder)  # Also after a restart of the machine.
            self.assertEqual(calls, [('ensure', 'wgs0', True)])
            tunnel.set_relay(self.folder, 'wgs0', False)
            self.assertEqual((calls[-1], tunnel.keep.read_tunnel(path('wgs0'))), (('remove', 'wgs0', ('only_relay', True)), before))
            with self.assertRaises(tunnel.Failed):
                tunnel.set_relay(self.folder, 'wgs1', True)
            with patch.object(tunnel.wg_forward, 'enabled', lambda: False), self.assertRaises(tunnel.Failed):
                tunnel.set_relay(self.folder, 'wgs0', True)

    def test_change_port(self):
        machine = self.machine()
        with patch.object(tunnel, 'udp_free', lambda port: port != 40000):
            tunnel.create(self.folder, '10.66.0.2/24')
            path = tunnel.saved(self.folder)['wgs0']
            before = path.read_text()
            tunnel.change_port(self.folder, 'wgs0', 41000)
            self.assertEqual(machine.sets, [('wgs0', 'listen-port', '41000')])
            self.assertEqual((path.read_text(), tunnel.listen_port(path)),
                             (before.replace(tunnel.AUTOPORT + '\n', '').replace('51820', '41000'), 41000))  # Deliberate change clears the auto mark.
            for name, port in (('wgs0', 40000), ('wg0', 42000)):
                with self.assertRaises(tunnel.Failed):
                    tunnel.change_port(self.folder, name, port)
            with patch.object(tunnel.keep, 'write_tunnel', side_effect=OSError), self.assertRaises(tunnel.Failed):
                tunnel.change_port(self.folder, 'wgs0', 43000)
            self.assertEqual(machine.sets[-1], ('wgs0', 'listen-port', '41000'))
        self.assertEqual(tunnel.checked('51820', '2'), [51820, 2])
        for port, keepalive in (('80', '25'), ('x', '25'), ('51820', '0'), ('51820', '999')):
            with self.assertRaises(tunnel.Failed):
                tunnel.checked(port, keepalive)

    def test_change_address(self):
        machine = self.machine()
        tunnel.create(self.folder, '10.66.0.2/24')
        path, live, down = tunnel.saved(self.folder)['wgs0'], ['10.66.0.2/24'], []

        def run(*cmd):
            if cmd[:4] == ('ip', '-4', 'address', 'add'):
                if '10.66.0.66/24' in cmd:
                    raise subprocess.CalledProcessError(1, cmd)
                live.append(cmd[4])
            elif cmd[:4] == ('ip', '-4', 'address', 'del'):
                first = live[0] == cmd[4]
                live.remove(cmd[4])
                if first:
                    live.clear()  # What Linux does unless promote_secondaries is set.
            elif cmd[-2:] == ('dev', 'wgs0') and 'show' in cmd:
                return json.dumps([{}, {'ifname': 'wgs0', 'addr_info': [{'local': a.split('/')[0], 'prefixlen': 24} for a in live]}])
            else:
                down.extend(c for c in cmd if c == 'down')
                return machine(*cmd)
            return ''
        with patch.object(tunnel, 'run', run):
            before = path.read_text()
            tunnel.change_address(self.folder, 'wgs0', '10.66.0.9')
            tunnel.change_address(self.folder, 'wgs0', '10.66.0.9')
            self.assertEqual((live, path.read_text(), down), (['10.66.0.9/24'], before.replace('10.66.0.2/24', '10.66.0.9/24'), []))
            for name, ip in (('wgs0', '10.67.0.9'), ('wgs0', '10.66.0.66'), ('wg0', '100.100.100.9')):
                with self.assertRaises(tunnel.Failed):
                    tunnel.change_address(self.folder, name, ip)
            self.assertEqual((live, str(tunnel.address(path))), (['10.66.0.9/24'], '10.66.0.9/24'))
            live[:] = ['10.66.0.2/24']  # Cut off after the file was written.
            tunnel.change_address(self.folder, 'wgs0', '10.66.0.9')
            self.assertEqual(live, ['10.66.0.9/24'])

    def test_stop_all_keeps_the_files(self):
        machine = self.machine()
        tunnel.create(self.folder, '10.66.0.1/24')
        tunnel.create(self.folder, '10.67.0.1/24')
        machine.links['wgs1']['public'] = 'somebody else'
        tunnel.stop_all(self.folder)
        self.assertEqual(set(machine.links), {'wg0', 'wgs1'})
        self.assertEqual(set(tunnel.saved(self.folder)), {'wgs0', 'wgs1'})
        self.assertEqual(tunnel.restore(self.folder), ['wgs0'])

    def test_restart(self):
        machine = self.machine()
        tunnel.create(self.folder, '10.66.0.1/24')
        machine.links['wgs0']['mark'] = 1
        tunnel.restart(self.folder, 'wgs0')
        self.assertNotIn('mark', machine.links['wgs0'])
        with self.assertRaises(tunnel.Failed):
            tunnel.restart(self.folder, 'wg0')

    def test_change_endpoint(self):
        machine = self.machine()
        tunnel.create(self.folder, '10.66.0.2/24', peers=[{'public_key': 'P', 'allowed_ips': '10.66.0.1/32', 'endpoint': '1.2.3.4:51820'}])
        tunnel.create(self.folder, '10.67.0.1/24')
        path = tunnel.saved(self.folder)['wgs0']
        self.assertEqual((tunnel.endpoint(path), tunnel.endpoint(tunnel.saved(self.folder)['wgs1'])), ('1.2.3.4:51820', ''))
        before = path.read_text()
        tunnel.change_endpoint(self.folder, 'wgs0', '1.2.3.4:51820')
        self.assertFalse(hasattr(machine, 'sets'))
        tunnel.change_endpoint(self.folder, 'wgs0', ' vpn.example.com:51000 ')
        self.assertEqual(machine.sets, [('wgs0', 'peer', 'P', 'endpoint', 'vpn.example.com:51000')])
        self.assertEqual(path.read_text(), before.replace('1.2.3.4:51820', 'vpn.example.com:51000'))
        for name, value in (('wgs0', 'x'), ('wgs0', 'a b:1'), ('wgs0', 'x:0'), ('wgs0', 'x:1\nPostUp = y:1'), ('wgs1', '1.1.1.1:1'), ('wg0', '1.1.1.1:1')):
            with self.assertRaises(tunnel.Failed):
                tunnel.change_endpoint(self.folder, name, value)

    def test_suggest(self):
        self.machine()
        self.assertEqual(tunnel.suggest(self.folder), {'name': 'wgs0', 'address': '10.66.0.1/24'})
        tunnel.create(self.folder, '10.66.0.1/24')
        self.assertEqual(tunnel.suggest(self.folder), {'name': 'wgs1', 'address': '10.67.0.1/24'})

    def test_name(self):
        self.machine()
        self.assertEqual(tunnel.create(self.folder, '10.66.0.1/24', name='vpn-1'), 'vpn-1')
        for name in ('wg0', 'vpn-1', '../x', '-a', 'a b', 'x' * 16):
            with self.assertRaises(tunnel.Failed):
                tunnel.create(self.folder, '10.67.0.1/24', name=name)
        self.assertEqual([p.name for p in (self.folder / 'wireguard').iterdir()], ['vpn-1.conf'])

    def test_file_is_plain_wg_quick(self):
        self.assertEqual(tunnel.text('10.66.0.2/24', 'K', 51820, [{'public_key': 'P', 'allowed_ips': '10.66.0.1/32', 'endpoint': 'v:51820'}]),
                         '[Interface]\nPrivateKey = K\nAddress = 10.66.0.2/24\nListenPort = 51820\nMTU = 1420\n\n'
                         '[Peer]\nPublicKey = P\nEndpoint = v:51820\nAllowedIPs = 10.66.0.1/32\nPersistentKeepalive = 25\n')

    def test_failure_leaves_nothing(self):
        for step, message in (('up', 'refused'), ('wireguard', 'WireGuard')):
            with patch.object(tunnel, 'run', Machine(fail=step)), self.assertRaisesRegex(tunnel.Failed, message):
                tunnel.create(self.folder, '10.66.0.2/24')
            self.assertEqual(tunnel.saved(self.folder), {})
