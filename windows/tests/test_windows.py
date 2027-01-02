"""python -m unittest discover tests   (changes nothing on this computer)"""
import base64
from contextlib import closing
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

APP = Path(__file__).resolve().parents[1] / 'app'
sys.path[:0] = [str(APP), str(APP / 'agent')]
import keep
import service
import store
import wg_forward
import wg_tunnel
import win
import win_adapters
import win_legacy
import win_routes
import win_update


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.calls, self.up, self.services = [], set(), set()
        for item in (patch.object(win, 'native', self.native), patch.object(win.time, 'sleep'),
                     patch.object(win_adapters, 'addresses', lambda: {n: [('10.9.9.3', 24)] for n in self.up} | {'Ethernet': [('192.168.1.5', 24)]}),
                     patch.object(win_adapters, 'outgoing', lambda: ('Ethernet', '192.168.1.5'))):
            item.start()
            self.addCleanup(item.stop)

    def native(self, command, **options):
        words = [str(c) for c in command]
        words[0] = Path(words[0]).name
        self.calls.append(' '.join(words))
        answer = SimpleNamespace(returncode=0, stdout='', stderr='')
        if words[:3] == ['wg.exe', 'show', 'interfaces']:
            answer.stdout = ' '.join(self.up)
        elif words[:2] == ['sc.exe', 'query']:
            answer.returncode = 0 if words[2].split('$')[1] in self.services else 1060
        elif words[:2] == ['sc.exe', 'start']:
            self.up.add(words[2].split('$')[1])
        elif words[1:2] == ['/installtunnelservice']:
            if self.refuse:
                answer.returncode, answer.stderr = 1, 'Access is denied'
            else:
                self.up.add(Path(words[2]).stem), self.services.add(Path(words[2]).stem)
        elif words[1:2] == ['/uninstalltunnelservice']:
            self.up.discard(words[2]), self.services.discard(words[2])
        return answer
    refuse = False

    def file(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / 'wgs0.conf'
        path.write_text('[Interface]\nListenPort = 51820\n')
        return path

    def test_tunnel_up_and_down(self):
        path = self.file()
        win.run(['wg-quick', 'up', str(path)], check=True)
        self.assertTrue(any('localport=51820' in c for c in self.calls))
        self.up.clear()  # Stopped by hand: the service is started, not installed twice.
        win.run(['wg-quick', 'up', str(path)], check=True)
        self.assertEqual(sum('/installtunnelservice' in c for c in self.calls), 1)
        win.run(['wg-quick', 'down', str(path)], check=True)
        self.assertEqual((self.up, self.services), (set(), set()))
        self.refuse = True
        with self.assertRaises(subprocess.CalledProcessError) as caught:
            win.run(['wg-quick', 'up', str(path)], check=True)
        self.assertEqual(caught.exception.stderr, 'Access is denied')

    def test_ip_and_missing_commands(self):
        self.up.add('wgs0')
        shown = json.loads(win.run(['ip', '-j', '-4', 'address', 'show', 'dev', 'wgs0'], capture_output=True).stdout)
        self.assertEqual(shown, [{'ifname': 'wgs0', 'addr_info': [{'family': 'inet', 'local': '10.9.9.3', 'prefixlen': 24}]}])
        self.assertEqual({n for n, _ in ((x['ifname'], 0) for x in json.loads(win.run(['ip', '-j', 'address', 'show']).stdout))}, {'wgs0', 'Ethernet'})
        self.assertEqual(json.loads(win.run(['ip', '-j', '-4', 'route', 'get', '1.1.1.1', 'from', '10.9.9.4', 'iif', 'wgs0']).stdout)[0]['dev'], 'Ethernet')
        self.assertEqual(json.loads(win.run(['ip', '-j', '-4', 'route', 'show', 'dev', 'wgs0']).stdout), [{'dst': '10.9.9.0/24'}])
        for command in (['iptables-legacy', '-S'], ['nft', 'list'], ['ip', 'link2']):
            with self.assertRaises(OSError):
                win.run(command)

    def test_port_change_opens_the_firewall(self):
        win.run(['wg', 'set', 'wgs0', 'listen-port', '51999'], check=True)
        self.assertTrue(any('localport=51999' in c for c in self.calls))


class PortTests(unittest.TestCase):
    """Changing the port reserves it on Windows so the dynamic allocator leaves it alone after a reboot."""
    def test_reserve_true_only_when_the_exclusion_is_verified(self):
        def added(command, timeout=30):  # The show after the add confirms the '*' for this port.
            words = [str(c) for c in command]
            out = '     51830       51830    *\n' if words[:5] == ['netsh', 'int', 'ipv4', 'show', 'excludedportrange'] else ''
            return SimpleNamespace(returncode=0, stdout=out, stderr='')
        with patch.object(win, 'text_of', added):
            self.assertTrue(win.reserve_udp_port('51830'))
        with patch.object(win, 'text_of', lambda command, timeout=30: SimpleNamespace(returncode=1, stdout='', stderr='từ chối')):
            self.assertFalse(win.reserve_udp_port('51830'))  # add failed and still no '*'.

    def test_claim_reclaims_then_reserves(self):
        order = []
        with patch.object(win, 'reclaim_port', lambda p: order.append('reclaim') or True), \
                patch.object(win, 'reserve_udp_port', lambda p: order.append('reserve') or True):
            self.assertTrue(win.claim('51830'))
        self.assertEqual(order, ['reclaim', 'reserve'])

    def listing(self, reserved):
        head = 'Protocol udp Port Exclusion Ranges\n\nStart Port    End Port\n----------    --------\n'
        return head + ('     51820       51820\n' if reserved else '      2869        2869    *\n')

    def spy(self, reserved):
        calls = []
        def note(command, **options):
            words = [str(c) for c in command]
            calls.append(' '.join(words))
            out = self.listing(reserved) if words[:5] == ['netsh', 'int', 'ipv4', 'show', 'excludedportrange'] else ''
            return SimpleNamespace(returncode=0, stdout=out, stderr='')
        return calls, note

    def test_reclaim_restarts_winnat_only_when_windows_holds_the_port(self):
        calls, note = self.spy(reserved=True)
        with patch.object(win, 'native', note), patch.object(win, 'text_of', lambda command, timeout=30: note(command)):
            win.reclaim_port('51820')
        self.assertEqual([c for c in calls if 'winnat' in c or 'add excludedportrange' in c],
                         ['net stop winnat /y',
                          'netsh int ipv4 add excludedportrange protocol=udp startport=51820 numberofports=1 store=persistent',
                          'net start winnat'])

    def test_reclaim_leaves_winnat_alone_for_a_port_a_real_program_holds(self):
        calls, note = self.spy(reserved=False)  # Nothing in the excluded ranges: held by a real program.
        with patch.object(win, 'native', note), patch.object(win, 'text_of', lambda command, timeout=30: note(command)):
            win.reclaim_port('51820')
        self.assertFalse([c for c in calls if 'winnat' in c])  # winnat is never touched.

    def test_claim_ports_reclaims_held_and_reserves_free(self):
        import keep
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        keep.write_tunnel(root / 'wireguard' / 'wgs0.conf', 'ListenPort = 51820\n')  # Held by Windows.
        keep.write_tunnel(root / 'wireguard' / 'wgs1.conf', 'ListenPort = 51830\n')  # Free.
        done = []
        with patch.object(win, 'udp_excluded', lambda port: int(port) == 51820), \
                patch.object(win, 'reclaim_port', lambda port: done.append(('reclaim', int(port)))), \
                patch.object(win, 'reserve_udp_port', lambda port: done.append(('reserve', int(port)))), \
                patch('builtins.print'):
            win.claim_ports(root)
        self.assertIn(('reclaim', 51820), done)
        self.assertIn(('reserve', 51830), done)
        self.assertNotIn(('reserve', 51820), done)  # The held one is reclaimed, not just reserved.

    def test_claim_ports_skips_a_broken_file(self):
        import keep
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        keep.write_tunnel(root / 'wireguard' / 'wgs0.conf', 'ListenPort = 51820\n')
        keep.write_tunnel(root / 'wireguard' / 'wgs1.conf', 'ListenPort = 51830\n')
        done, real = [], keep.read_tunnel
        def read(path):
            if path.stem == 'wgs0':
                raise OSError('locked')
            return real(path)
        with patch.object(win.keep, 'read_tunnel', read), patch.object(win, 'udp_excluded', lambda p: False), \
                patch.object(win, 'reserve_udp_port', lambda p: done.append(int(p)) or True), patch('builtins.print'):
            win.claim_ports(root)
        self.assertEqual(done, [51830])  # One unreadable file does not stop the others.


class AddressTests(unittest.TestCase):
    def test_tunnel_is_started_again_only_for_another_address(self):
        """Windows reads the address of a tunnel from its file when it starts."""
        live, started = {'ip': '10.8.0.3'}, []
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'wireguard' / 'wgs0.conf'
            keep.write_tunnel(path, wg_tunnel.text('10.8.0.3/24', 'x', 51820, ()))

            def run(*cmd):
                return 'wgs0' if cmd[0] == 'wg' else json.dumps([{'ifname': 'wgs0', 'addr_info': [{'local': live['ip'], 'prefixlen': 24}]}])

            def restart(root, name):
                live['ip'] = str(wg_tunnel.address(wg_tunnel.saved(root)[name]).ip)
                started.append(live['ip'])
            with patch.object(wg_tunnel, 'run', run), patch.object(wg_tunnel, 'restart', restart):
                for ip in ('10.8.0.3', '10.8.0.9', '10.8.0.9'):
                    wg_tunnel.change_address(folder, 'wgs0', ip)
        self.assertEqual(started, ['10.8.0.9'])


class ForwardTests(unittest.TestCase):
    def setUp(self):
        wg_forward._STATE.clear()

    def test_real_check_only_when_needed(self):
        answers, scripts = [{'complete': False}, {'complete': True}], []

        def run(command, **options):
            scripts.append(command[-1])
            return SimpleNamespace(stdout='noise\n' + json.dumps(answers.pop(0)))
        with patch.object(wg_forward.subprocess, 'run', run):
            self.assertTrue(wg_forward.ensure('wgs0', '10.9.9.0/24'))
            for _ in range(5):
                self.assertFalse(wg_forward.ensure('wgs0', '10.9.9.0/24'))
        self.assertEqual(['New-NetNat' in s for s in scripts], [False, True])
        self.assertIn("$nat='wg-agent-wgs0'", scripts[1])

    def test_without_netnat(self):
        with patch.object(wg_forward.subprocess, 'run', return_value=SimpleNamespace(stdout='{"complete":false,"reason":"missing"}')):
            wg_forward.ensure('wgs0', '10.9.9.0/24')
        self.assertFalse(wg_forward.complete('wgs0', '10.9.9.0/24'))
        self.assertEqual(wg_forward.reason('wgs0'), wg_forward.MISSING)

    def test_names_cannot_carry_commands(self):
        for name in ("a'; x", 'a b', '$(x)', ''):
            with self.assertRaises(ValueError):
                wg_forward.powershell(name, '10.9.9.0/24')


class FirewallTests(unittest.TestCase):
    def test_port_and_network_are_opened_and_closed(self):
        calls = []
        def netsh(command, timeout=30):
            calls.append([str(c) for c in command])
            return SimpleNamespace(returncode=0, stdout='51999\n' if 'listen-port' in command else '', stderr='')
        with patch.object(win, 'text_of', netsh), patch('builtins.print') as said:
            self.assertTrue(win.allow('wgs0', win.listening('wgs0'), '10.9.9.0/24'))
            added = [c for c in calls if 'add' in c]
            self.assertIn('localport=51999', added[0])
            self.assertIn('protocol=UDP', added[0])
            self.assertIn('remoteip=10.9.9.0/24', added[1])
            self.assertEqual(str(said.call_args_list).count('THÀNH CÔNG'), 2)
            view = win.firewall_view('wgs0', '10.9.9.0/24')
            self.assertTrue(view['open'])
            self.assertIn('netsh advfirewall firewall add rule "name=WG Agent wgs0 VPN" dir=in action=allow', view['commands'][1])
            calls.clear()
            win.close_port('wgs0')
        self.assertEqual([c[-1] for c in calls], ['name=WG Agent wgs0', 'name=WG Agent wgs0 VPN'])
        calls.clear()
        with patch.object(win, 'text_of', netsh), patch('builtins.print'):  # A computer that is only a client.
            self.assertTrue(win.let_in('wgs0', '10.9.9.0/24', True))
            self.assertIn('remoteip=10.9.9.0/24', calls[-1])
            self.assertFalse(any('protocol=UDP' in c for c in calls))
            self.assertTrue(win.let_in('wgs0', '10.9.9.0/24', False))
        self.assertEqual(calls[-1][-2:], ['rule', 'name=WG Agent wgs0 VPN'])

    def test_a_refusal_is_said(self):
        with patch.object(win, 'text_of', lambda *a, **k: SimpleNamespace(returncode=1, stdout='need administrator', stderr='')), patch('builtins.print') as said:
            self.assertFalse(win.allow('wgs0', 51999))
            self.assertFalse(win.firewall_view('wgs0', '10.9.9.0/24')['open'])
        self.assertIn('LỖI', str(said.call_args_list))


class RouteTests(unittest.TestCase):
    def ensure(self, prefix, present, peers='A\t10.9.9.1/32\nB\t10.9.9.4/32, 192.168.0.0/24\nC\t8.8.8.8/32\n'):
        import ipaddress
        calls = []
        with patch.object(win_adapters, 'addresses', lambda: {'wg5': [('10.9.9.3', prefix)]}), patch.object(win_adapters, 'indexes', lambda: {'wg5': 7}), \
                patch.object(win_routes, 'hosts', lambda index: set(present)), patch.object(win_routes, 'netsh', lambda *a: calls.append(a) or True), \
                patch.object(win_routes.subprocess, 'run', return_value=SimpleNamespace(stdout=peers)):
            return win_routes.ensure('wg5', ipaddress.ip_network('10.9.9.0/24')), calls

    def test_only_where_windows_has_no_route(self):
        win_routes.ADDED.clear()
        self.assertEqual(self.ensure(24, ()), ((0, 0), []))
        self.assertEqual(self.ensure(32, {'10.9.9.1'}), ((1, 0), [('add', '10.9.9.4', 7)]))
        # Peer B is gone: only the route made here is removed.
        self.assertEqual(self.ensure(32, {'10.9.9.1', '10.9.9.4', '10.9.9.200'}, 'A\t10.9.9.1/32\n'), ((0, 0), [('delete', '10.9.9.4', 7)]))


    def test_network_behind_a_device(self):
        import ipaddress
        calls, present = [], {'10.9.9.0/24'}
        win_routes.NETWORKS.clear()
        with patch.object(win_adapters, 'indexes', lambda: {'wg5': 7}), patch.object(win_routes, 'table', lambda index: set(present)), \
                patch.object(win_routes, 'netsh', lambda *a: calls.append(a) or True):
            self.assertEqual(win_routes.networks('wg5', set()), ([], [], []))
            self.assertEqual(win_routes.networks('wg5', {'192.168.50.0/24'}), (['192.168.50.0/24'], [], []))
            present.add('192.168.50.0/24')
            self.assertEqual(win_routes.networks('wg5', {'192.168.50.0/24'}), ([], [], []))
            self.assertEqual(win_routes.networks('wg5', set()), ([], ['192.168.50.0/24'], []))
        self.assertEqual(calls, [('add', '192.168.50.0', 7, 24), ('delete', '192.168.50.0', 7, 24)])

    def test_route_of_an_earlier_run_is_still_removed(self):
        kept, calls, present = {}, [], {'11.11.11.0/25', '192.168.9.0/24'}
        fake = SimpleNamespace(setting=kept.get, put=kept.__setitem__)
        with patch.dict(sys.modules, store=fake), patch.object(win_adapters, 'indexes', lambda: {'wg5': 7}), patch.object(win_routes, 'table', lambda index: set(present)), \
                patch.object(win_routes, 'netsh', lambda *a: calls.append(a) or True):
            win_routes.NETWORKS.clear()
            win_routes.networks('wg5', {'11.11.11.0/25', '10.1.0.0/16'})
            self.assertEqual(kept, {'routes_made': ['10.1.0.0/16']})  # The others were there before.
            present.add('10.1.0.0/16')
            win_routes.NETWORKS.clear()  # The agent starts again.
            self.assertEqual(win_routes.networks('wg5', set()), ([], ['10.1.0.0/16'], []))
            self.assertEqual(kept, {'routes_made': []})
        self.assertEqual([c[:2] for c in calls], [('add', '10.1.0.0'), ('delete', '10.1.0.0')])

    def test_reads_the_real_table(self):
        self.assertIsInstance(win_routes.table(-1), set)

    def test_beside_a_tunnel(self):
        row = lambda interface, metric, mask=0: SimpleNamespace(destination=0, mask=mask, interface=interface, metric1=metric)
        with patch.object(win_adapters, 'indexes', lambda: {'wgs0': 7}), patch.object(win_routes, 'rows', lambda: [row(7, 1), row(3, 50), row(4, 20), row(5, 1, 255)]):
            self.assertEqual(win_routes.beside('other'), {})
            with patch.object(win_routes.socket, 'socket') as made, patch.object(win_routes.socket, 'gethostbyname', lambda n: '192.0.2.1'):
                win_routes.beside('wgs0')['connect'](('vpn.example', 9555), timeout=5)
            made.return_value.setsockopt.assert_called_with(0, 31, bytes([0, 0, 0, 4]))
            made.return_value.connect.assert_called_with(('192.0.2.1', 9555))
        with patch.object(win_adapters, 'indexes', lambda: {'wgs0': 7}), patch.object(win_routes, 'rows', lambda: [row(7, 1)]):
            self.assertEqual(win_routes.beside('wgs0'), {})


class LegacyTests(unittest.TestCase):
    def test_settings_file(self):
        for arguments, path in ((r'"C:\a b\ops1\win_gateway_agent.py" run --config "D:\x y\c.json"', r'D:\x y\c.json'),
                                (r'C:\w\ops1\win_gateway_agent.py run --config=D:\c.json', r'D:\c.json'), (r'"C:\a b\ops1\win_gateway_agent.py" run', r'C:\a b\config.json')):
            self.assertEqual(win_legacy.config_path(arguments), Path(path))

    def test_found_draft_and_unknown(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'config.json'
            path.write_text(json.dumps({'interface': 'WG00', 'wg_ip': '10.0.0.3', 'controller': 'c', 'port': 9000, 'sync_interval': 5, 'registration': {'enabled': True, 'role': 'gateway', 'key': 'k' * 40}}), encoding='utf-8-sig')
            task = {'task': '\\WG00-Gateway-Agent', 'state': 'Enabled', 'arguments': 'win_gateway_agent.py run --config "%s"' % path}
            with patch.object(win_legacy, 'powershell', return_value=[task]), patch.object(win_legacy, 'running', return_value=[task['arguments']]):
                old = win_legacy.for_interface('wg00')
                self.assertIsNone(win_legacy.for_interface('wg1'))
        self.assertEqual((old['task'], old['active']), (task['task'], True))  # The task, not the process that it started.
        self.assertEqual(win_legacy.draft(old), {'controller': 'c', 'port': 9000, 'interface': 'WG00', 'wg_ip': '10.0.0.3', 'registration': {'key': 'k' * 40, 'role': 'gateway'}})
        old['config']['registration']['role'] = 'client'
        self.assertEqual(win_legacy.draft(old)['registration'], {})
        with patch.object(win_legacy, 'powershell', side_effect=subprocess.CalledProcessError(1, 'x')), patch.object(win_legacy, 'running', return_value=[]):
            self.assertTrue(win_legacy.for_interface('WG00')['unknown'])
        self.assertEqual(win_legacy.parts("\\a'b\\c"), ["\\a''b", 'c'])


class ThisComputerTests(unittest.TestCase):
    """Reads only."""
    def test_adapters(self):
        found = win_adapters.addresses()
        self.assertIn(('127.0.0.1', 8), [a for items in found.values() for a in items])

    def test_name_is_given_once(self):
        first = win.one_per_name('wg-agent-test')
        self.assertTrue(first)
        self.assertIsNone(win.one_per_name('wg-agent-test'))
        win.ctypes.WinDLL('kernel32').CloseHandle(win.ctypes.c_void_p(first))
        self.assertTrue(win.one_per_name('wg-agent-test'))

    def test_log_rotates(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(service, 'LIMIT', 100):
            log = service.Log(Path(folder) / 'logs' / 'agent.log')
            for number in range(60):
                log.write('dòng %d\n' % number)
            log.file.close()
            names = sorted(p.name for p in (Path(folder) / 'logs').iterdir())
            self.assertEqual(names, ['agent.1.log', 'agent.2.log', 'agent.3.log', 'agent.log'])

    def test_log_keeps_writing_when_rotation_is_temporarily_locked(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(service, 'LIMIT', 10), \
                patch.object(service, 'replace_log', side_effect=OSError('locked')):
            log = service.Log(Path(folder) / 'logs' / 'agent.log')
            log.write('12345678901')
            log.write('tiếp tục\n')
            self.assertIn('tiếp tục', log.path.read_text(encoding='utf-8'))
            log.file.close()


class SecretTests(unittest.TestCase):
    """DPAPI of the account that runs the tests."""
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / 'wireguard' / 'wgs0.conf'
        quiet = patch('builtins.print')
        quiet.start()
        self.addCleanup(quiet.stop)

    def test_files_hold_no_readable_key(self):
        keep.write_tunnel(self.path, 'PrivateKey = secret\nListenPort = 1\n')
        self.assertEqual([p.name for p in self.path.parent.iterdir()], ['wgs0.conf.dpapi'])
        self.assertNotIn(b'secret', keep.sealed(self.path).read_bytes())
        self.assertEqual((keep.tunnels(self.path.parent), keep.read_tunnel(self.path)), ([self.path], 'PrivateKey = secret\nListenPort = 1\n'))
        keep.remove_tunnel(self.path)
        self.assertEqual(list(self.path.parent.iterdir()), [])
        self.assertEqual((keep.unseal(keep.seal('é')), keep.unseal('old'), keep.unpack(keep.pack({'a': 1})), keep.unpack({'a': 1})), ('é', 'old', {'a': 1}, {'a': 1}))

    def test_data_of_another_computer_is_not_used(self):
        keep.write_tunnel(self.path, 'x')
        data = bytearray(keep.sealed(self.path).read_bytes())
        data[len(data) // 2] ^= 1
        keep.sealed(self.path).write_bytes(data)
        self.assertEqual(keep.tunnels(self.path.parent), [])
        with self.assertRaises(keep.Foreign):
            keep.unseal('dpapi:' + base64.b64encode(data).decode())

    def database(self):
        path = self.root / 'wgs0' / 'agent.db'
        path.parent.mkdir()
        with closing(sqlite3.connect(path)) as con, con:
            con.execute('CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            con.executemany('INSERT INTO settings VALUES(?,?)', [('config', json.dumps({'key': 'topsecret' * 5, 'persistent_keepalive': 2})), ('mode', '"active"')])
        return path

    def test_old_files_are_encrypted_once(self):
        database, moved = self.database(), []
        self.path.parent.mkdir()
        self.path.write_text('PrivateKey = secret\n')
        for _ in range(2):
            keep.protect(self.root, lambda *a: moved.append(a) or True)
        self.assertEqual(moved, [('wgs0', self.path, keep.sealed(self.path))])
        self.assertFalse(self.path.exists())
        self.assertNotIn(b'topsecret', database.read_bytes())
        self.assertEqual(store.saved_config(database)['key'], 'topsecret' * 5)
        self.assertTrue(store.set_keepalive(database, 9))
        self.assertNotIn(b'topsecret', database.read_bytes())
        self.assertEqual(store.keepalive(database), 9)

    def test_plain_file_stays_when_the_service_cannot_be_changed(self):
        self.path.parent.mkdir()
        self.path.write_text('x')
        keep.protect(self.root, lambda *a: False)
        self.assertEqual([p.name for p in self.path.parent.iterdir()], ['wgs0.conf'])

    def test_tunnel_that_cannot_read_the_encrypted_file_gets_a_plain_one(self):
        keep.write_tunnel(self.path, 'ListenPort = 1\n')
        up, services = set(), set()

        def native(command, **options):
            words = [str(c) for c in command]
            answer = SimpleNamespace(returncode=0, stdout=' '.join(up) if words[1:3] == ['show', 'interfaces'] else '        STATE              : 1  STOPPED\n', stderr='')
            if words[1] == '/installtunnelservice':
                services.add('wgs0')
                if not words[2].endswith('.dpapi'):
                    up.add('wgs0')
            elif words[1] == '/uninstalltunnelservice':
                services.discard('wgs0')
            elif words[1] == 'query':
                answer.returncode = 0 if services else 1060
            return answer
        clock = iter(range(0, 100000, 5))
        with patch.object(win, 'native', native), patch.object(win.time, 'sleep'), patch.object(win.time, 'monotonic', lambda: next(clock)), \
                patch.object(win_adapters, 'addresses', lambda: {'wgs0': [('10.9.9.3', 24)]}):
            self.assertEqual(win.quick('up', self.path), '')
        self.assertEqual(sorted(p.name for p in self.path.parent.iterdir()), ['wgs0.conf', 'wgs0.plain'])


class UpdateTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state, self.program = Path(folder.name) / 'state', Path(folder.name) / 'program'
        (self.program / 'app').mkdir(parents=True)
        (self.program / 'app' / 'which').write_text('old')

    def package(self, version='99-win', **extra):
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as z:
            for name, text in {'app/version.py': "VERSION = '%s'\n" % version, 'app/service.py': '', 'app/which': 'new', 'Uninstall.ps1': 'u', **extra}.items():
                z.writestr('WG-Agent-Windows/' + name, text)
        return out.getvalue()

    def which(self):
        return (self.program / 'app' / 'which').read_text()

    def test_install_and_undo(self):
        win_update.stage(self.state, '99', self.package())
        self.assertTrue(win_update.ready(self.state))
        self.assertEqual((win_update.exchange(self.state, self.program), self.which(), win_update.ready(self.state)), ('99', 'new', False))
        win_update.undo(self.state, self.program, '99')
        self.assertEqual(self.which(), 'old')
        self.assertIn('bản cũ', win_update.failure(self.state, '99'))
        self.assertEqual(win_update.failure(self.state, '100'), '')
        win_update.stage(self.state, '99', self.package())
        win_update.exchange(self.state, self.program)
        win_update.finish(self.state, self.program, '99')
        self.assertEqual((self.which(), win_update.failure(self.state, '99'), sorted(p.name for p in self.program.iterdir())), ('new', '', ['Uninstall.ps1', 'app']))

    def test_bad_packages_are_never_ready(self):
        for content in (self.package('98-win'), self.package(**{'app/../../x': ''}), self.package(**{'app/C:x': ''}), self.package(**{'app/bad.py': 'def'}), b'no zip'):
            with self.assertRaises((ValueError, SyntaxError, zipfile.BadZipFile)):
                win_update.stage(self.state, '99', content)
            self.assertFalse(win_update.ready(self.state))


if __name__ == '__main__':
    unittest.main()
