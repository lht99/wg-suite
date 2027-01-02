"""A computer that is only a client: the real agent code against the real Controller code, with two pretended WireGuards."""
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import agent_enroll
import controller_server
import modules
from modules import applied, client_config, gateway_db
from modules import route_diagnostics
import mover
import peer_issue as issue
import peer_removal
import test_peer_issue

AGENT = os.environ.get('NAS_APP', str(Path(__file__).resolve().parents[3] / 'app/next/agent'))
sys.path.append(AGENT)
modules.__path__.append(AGENT + '/modules')
import nas_client
import nas_pair
import store
import version
import wg_tunnel

DATA = dict(test_peer_issue.DATA, public_host='vpn.example', port=9555)
NAS = 'N' * 43 + '='
VPS = 'V' * 43 + '='


class ClientTests(unittest.TestCase):
    def test_changing_configuration_is_not_sent_partially(self):
        import settings
        with patch.object(client_config, 'authentic', return_value=('public', 'key')), \
             patch.object(client_config.peer_issue, 'remember_version'), \
             patch.object(client_config.agent_password, 'heard'), \
             patch.object(client_config, 'described', side_effect=settings.Invalid('changing')):
            result = client_config.client_config({'nonce': 'nonce'})
        self.assertEqual(result['status'], 'error')
        self.assertNotIn('answer', result)

    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.root, self.vps, self.pc, self.actions, self.dead = Path(folder.name), {}, {}, [], set()
        path = self.root / 'gateway.db'
        gateway_db.init_db(path)
        import sqlite3
        connect = lambda: sqlite3.connect(path)
        con = connect()
        con.execute('INSERT INTO gateways(wg_ip,role,public_key) VALUES(?,?,?)', ('10.8.0.2', 'gateway', NAS))
        con.execute('INSERT INTO wg_peer_registry(public_key,wg_ip,active,last_seen) VALUES(?,?,1,1)', (NAS, '10.8.0.2'))
        con.commit()
        con.close()
        self.asked = threading.Lock()  # The computer that joins asks from a thread of its own.
        self.connect, self.nas_at = connect, '203.0.113.9:40001'
        self.direction = {'state': 'here'}
        from modules import endpoint_discovery
        real_address = endpoint_discovery.address
        # Documentation addresses stand in for public WireGuard endpoints in this simulation.
        simulated_address = lambda v, public=True: v if public and isinstance(v, str) and v.startswith('203.0.113.') else real_address(v, public)
        for patcher in (patch.object(endpoint_discovery, 'db_readonly', connect),
                        patch.object(endpoint_discovery, 'address', simulated_address),
                        patch.object(endpoint_discovery, 'wg_snapshot', lambda issue, interface: issue.traffic(interface))):
            patcher.start()
            self.addCleanup(patcher.stop)
        item = patch.object(route_diagnostics, 'db', connect)
        item.start()
        self.addCleanup(item.stop)
        for item in (*(patch.object(m, n, connect) for m in (issue, peer_removal) for n in ('db',)), *(patch.object(m, 'db_readonly', connect) for m in (issue, client_config)),
                     patch.object(issue.host, 'output', self.vps_wg), patch.object(issue.host, 'interfaces', return_value=[{'interface': 'wg0', 'udp_port': 51820, 'public_key': VPS}]),
                     patch.object(client_config.settings, 'read', lambda name: DATA), patch.object(mover, 'direction', lambda: self.direction), patch.object(mover, 'finished', lambda: False),
                     patch.dict(os.environ, WG_ENROLL_DB=str(self.root / 'enroll.db'), WG_AGENT_REGISTRATION_KEY='m' * 40), patch.dict(agent_enroll._PRIVATE, clear=True),
                     patch.object(nas_pair, 'POLL_SECONDS', 0.02), patch.object(store, 'ROOT', self.root), patch.object(nas_client.time, 'sleep', lambda s: None),
                     patch.object(wg_tunnel, 'interfaces', lambda: list(self.pc)), patch.object(wg_tunnel, 'networks_in_use', lambda: []), patch.object(wg_tunnel, 'quick', self.quick),
                     patch.object(nas_client, 'dump', return_value={NAS: {'endpoint': 'old.invalid:1', 'latest_handshake': 0}}),
                     patch.object(nas_client.RxActivity, 'annotate', lambda self, peers: {k: dict(v, rx_idle_for=60) for k, v in peers.items()}),
                     patch.object(nas_client.subprocess, 'run', self.pc_wg), patch('builtins.print')):
            item.start()
            self.addCleanup(item.stop)

    def vps_wg(self, *cmd):
        if cmd[1] == 'show':
            import time
            return {'endpoints': f'{NAS}\t{self.nas_at or "(none)"}\n', 'latest-handshakes': f'{NAS}\t{int(time.time()) - 9 if self.nas_at else 0}\n', 'peers': '\n'.join(self.vps)}.get(
                cmd[3], ''.join('%s\t%s\n' % i for i in self.vps.items()))
        self.vps.pop(cmd[4], None) if cmd[-1] == 'remove' else self.vps.update({cmd[4]: cmd[-1]})
        return ''

    def quick(self, action, path):
        self.actions.append(action)
        if action == 'down':
            return self.pc.pop(path.stem)
        self.pc[path.stem] = nas_client.keep.read_tunnel(path)

    def pc_wg(self, cmd, **options):
        self.actions.append(cmd[5:])

    def call(self, request, host, port, timeout=10, secret=None, label=None, **kwargs):
        if host in self.dead:
            return {'status': 'error', 'message': 'timed out'}
        with self.asked:  # Stands in for the decrypted path: the sealing params are accepted and ignored here.
            return json.loads(json.dumps(controller_server.handle(request, '1.1.1.1')))

    def join(self, **form):
        made = []
        join = nas_client.Join('vpn.example', 9555, made.append, request=self.call)
        join.start()
        self.addCleanup(join.cancelled.set)
        with self.asked, patch.dict(agent_enroll._PRIVATE, clear=True):  # The web page asks from another process, which has none of the keys.
            waiting, = agent_enroll.pending()
        self.assertTrue(waiting['client'])
        given, tunnel = issue.for_client(DATA, waiting['public_key'], {'label': 'PC', **form})
        agent_enroll.assign(waiting['id'], given, tunnel)
        with self.asked, patch.dict(agent_enroll._PRIVATE, clear=True):
            agent_enroll.decide(waiting['id'], True, str(self.root / 'gateway.db'))
        import time
        end = time.time() + 5
        while not (join.result or join.view()['state'] == 'failed') and time.time() < end:
            threading_wait()
        self.assertEqual(made, ['wgs0'], join.view())
        client = nas_client.Client('wgs0', self.call, lambda *a, **k: None)
        self.actions.clear()
        return client, given, waiting['public_key']

    def test_new_password_from_the_controller(self):
        import agent_password
        import nas_password
        client, ip, key = self.join()
        with patch.object(agent_password, 'db', self.connect), patch.object(agent_password, 'db_readonly', self.connect):
            agent_password._HEARD.clear()
            write = lambda data: nas_client.nas_install.write_record(store.manager_path(), dict(data, version=1))
            write({'auth': dict(store.hash_login('me', 'long password'), totp='ABC'), 'instances': []})
            client.tick()
            before = client.version
            made, _ = agent_password.reset(DATA, ip, key)
            self.assertNotEqual(client_config.described(key)['version'], before)  # The held question is answered.
            client.tick()
            self.assertEqual((agent_password.state(key, made['id']), nas_password.take(write), nas_password.take(write)), ('waiting', True, False))
            auth = store.manager()['auth']
            self.assertEqual((auth['username'], 'totp' in auth, store.Login(auth).check('me', made['password'])), ('me', False, True))
            client.tick()
            self.assertEqual(agent_password.state(key, made['id']), 'done')
            self.assertNotIn('password', client_config.described(key))

    def test_joins_and_follows_every_change(self):
        client, ip, key = self.join(gateway='10.8.0.2', dns='1.1.1.1')
        self.assertIn('AllowedIPs = 10.8.0.2/32, 0.0.0.0/0', self.pc['wgs0'])
        self.assertIn('Endpoint = vpn.example:51820', self.pc['wgs0'])
        self.assertNotIn(client.data['key'], ('m' * 40,))  # Not the key of the agents.
        con = self.connect()
        self.assertEqual(con.execute('SELECT role FROM gateways WHERE wg_ip=?', (ip,)).fetchone()[0], 'client')
        con.close()
        client.tick()
        self.assertEqual((client.state, self.actions), ('ok', []))
        self.nas_at = '203.0.113.77:5'  # The gateway moved: no restart.
        client.tick()
        self.assertEqual(self.actions, [['endpoint', '203.0.113.77:5']])
        self.nas_at = ''  # Gone for a while: the last address stays.
        client.tick()
        self.assertEqual(len(self.actions), 1)
        self.nas_at = '203.0.113.77:5'
        self.actions.clear()
        issue.change(DATA, ip, key, {'label': 'PC', 'gateway': '10.8.0.2', 'gateway_allowed': '192.168.5.0/24', 'dns': '1.1.1.1'})
        client.tick()
        self.assertEqual(self.actions, ['down', 'up'])
        self.assertIn('192.168.5.0/24', self.pc['wgs0'])
        self.assertNotIn('0.0.0.0/0', self.pc['wgs0'])
        self.assertIn('AllowedIPs', nas_client.keep.read_tunnel(client.file()))
        self.assertEqual(issue.show(DATA, ip, key)['config'], '')
        self.assertTrue(issue.listed()[0]['managed'])

    def test_the_address_of_another_gateway_as_a_network(self):
        other = 'B' * 43 + '='
        con = self.connect()
        con.execute('INSERT INTO gateways(wg_ip,role,public_key) VALUES(?,?,?)', ('10.8.0.3', 'gateway', other))
        con.execute('INSERT INTO wg_peer_registry(public_key,wg_ip,active,last_seen) VALUES(?,?,1,1)', (other, '10.8.0.3'))
        con.commit()
        con.close()
        both = lambda *cmd: self.vps_wg(*cmd) + ({'endpoints': other + '\t203.0.113.10:7\n', 'latest-handshakes': other + '\t%d\n' % __import__('time').time()}.get(cmd[3], '') if cmd[1] == 'show' else '')
        with patch.object(issue.host, 'output', both):
            self.join(gateway='10.8.0.2', gateway_allowed='10.8.0.3/32, 192.168.1.0/24', allowed='10.8.0.0/24')
        self.assertIn('AllowedIPs = 10.8.0.2/32, 192.168.1.0/24\n', self.pc['wgs0'])
        self.assertEqual(self.pc['wgs0'].count('10.8.0.3/32'), 1)

    def test_handshake_without_internet(self):
        config = {'dns': '198.51.100.53', 'peers': [{'wg_ip': '10.8.0.1', 'label': 'VPS', 'public_key': VPS, 'allowed_ips': ['10.8.0.0/24']}, {'wg_ip': '10.8.0.2', 'label': 'PC', 'public_key': NAS, 'allowed_ips': ['10.8.0.2/32', '0.0.0.0/0']}]}
        shaken = {NAS: {'latest_handshake': 990}}
        say = lambda ip, dns, live=shaken, config=config: nas_client.internet(config, live, 1000, lambda address: ip, lambda server: dns)
        self.assertEqual(say(True, True), '')
        self.assertIn('DNS chính và dự phòng không trả lời', say(True, False))
        self.assertIn('Đã bắt tay với PC (10.8.0.2)', say(False, False))
        self.assertIn('Chưa bắt tay', say(False, False, {}))
        self.assertEqual(say(False, False, config=dict(config, peers=config['peers'][:1])), '')  # The Internet does not go there.

    def test_the_controller_hears_about_the_internet(self):
        client, ip, key = self.join(gateway='10.8.0.2')
        with patch.object(applied, 'note') as note:
            for text in ('', 'DNS {x} hỏng', 'DNS {x} hỏng', ''):
                client.internet = text
                client.tick()
        said = [c.args[2] for c in note.call_args_list if 'Internet' in c.args[2]]
        self.assertEqual([s.split(':')[0] for s in said], ['LỖI', 'THÀNH CÔNG'])

    def test_every_network_at_one_peer(self):
        peers = issue.once([{'allowed_ips': ['10.8.0.3/32']}, {'allowed_ips': ['10.8.0.2/32', '10.8.0.3/32']}, {'allowed_ips': ['10.8.0.3/32']}], '10.8.0.1')
        self.assertEqual([p['allowed_ips'] for p in peers], [['10.8.0.1/32'], ['10.8.0.2/32'], ['10.8.0.3/32']])

    def test_a_refused_configuration_says_why(self):
        peer = {'public_key': VPS, 'endpoint': '1.2.3.4:5', 'allowed_ips': ['10.8.0.1/32'], 'keepalive': 25, 'wg_ip': '10.8.0.1'}
        answer = {'key': 'a' * 64, 'tunnel': {'public_key': VPS, 'vps_ip': '10.8.0.1', 'port': 9555, 'config': {'address': '10.8.0.9', 'network': '10.8.0.0/24', 'peers': [peer, dict(peer, public_key=NAS)]}}}
        with self.assertRaisesRegex(ValueError, '10.8.0.1/32 nằm ở hai peer'):
            nas_client.Join('vpn.example', 9555, None).approved(json.dumps(answer))

    def test_only_chosen_networks_go_through_the_gateway(self):
        self.join(gateway='10.8.0.2', gateway_allowed='1.1.1.1/32, 192.168.1.0/24')
        self.assertIn('AllowedIPs = 10.8.0.2/32, 1.1.1.1/32, 192.168.1.0/24\n', self.pc['wgs0'])
        self.assertNotIn('0.0.0.0/0', self.pc['wgs0'])
        self.assertNotIn('DNS', self.pc['wgs0'])

    def test_what_a_device_sends_through_a_gateway_reaches_that_gateway(self):
        from modules import gateway_manager
        answer = issue.create(DATA, {'label': 'Phone', 'gateway': '10.8.0.2', 'gateway_allowed': '1.1.1.1/32'})
        saved = {'default_gateway': ''}
        with patch.object(gateway_manager, 'db_readonly', self.connect), patch.object(gateway_manager.settings, 'read', lambda name: saved), patch.object(gateway_manager.mover, 'instruction', lambda ip: None):
            row, = gateway_manager.export_gateway('10.8.0.2')['peers']
            self.assertEqual((row['allowed_ips'], row['through']), (answer['wg_ip'] + '/32', '1.1.1.1/32'))
            saved['default_gateway'] = '10.8.0.9'  # The device follows the default gateway.
            self.assertEqual(gateway_manager.export_gateway('10.8.0.2')['peers'][0]['through'], '')
        self.assertEqual((issue.listed()[0]['gateway'], issue.listed()[0]['through']), ('10.8.0.2', ['1.1.1.1/32']))

    def test_the_controller_hears_whether_the_change_is_in_use(self):
        client, ip, key = self.join(gateway='10.8.0.2')
        client_config._KNOWN.clear()
        lines = []
        with patch.object(applied, 'note', lambda g, p, text: lines.append(text)):
            client.tick(), client.tick()
            issue.change(DATA, ip, key, {'label': 'PC', 'gateway': '10.8.0.2', 'gateway_allowed': '1.1.1.1/32', 'dns': ''})
            with patch.object(wg_tunnel, 'quick', side_effect=wg_tunnel.Failed('không lên')), self.assertRaises(wg_tunnel.Failed):
                client.tick()
            client.state, client.message = 'error', 'không lên'
            client.tick()
            client.tick()
            client.tick()
        self.assertEqual([l.split(':')[0] for l in lines], ['LỖI', 'THÀNH CÔNG'])
        self.assertIn('1.1.1.1/32', lines[1])

    def test_locked_and_deleted_devices_get_their_internet_back(self):
        client, ip, key = self.join(gateway='10.8.0.2')
        issue.pause(DATA, ip, key, True)
        self.dead.add('10.8.0.1')  # Not through the tunnel any more.
        for _ in range(nas_client.OUTSIDE_AFTER):
            client.tick()
        self.assertEqual((client.state, self.pc), ('paused', {}))
        self.assertEqual(nas_client.Client('wgs0', self.call, lambda *a, **k: None).state, 'paused')  # Also after a restart.
        issue.pause(DATA, ip, key, False)
        client.tick()
        client.tick()
        self.assertEqual((client.state, list(self.pc)), ('ok', ['wgs0']))
        peer_removal.delete('wg0', ip, key)
        for _ in range(nas_client.OUTSIDE_AFTER):
            client.tick()
        self.assertEqual((client.state, self.pc), ('gone', {}))

    def test_moves_with_the_controller_or_goes_back(self):
        client, ip, key = self.join()
        self.direction = {'state': 'finished', 'move': {'id': 'x', 'host': 'new.example', 'port': 9777, 'udp': 51999}}
        clock = [0.0]
        def stay(seconds=None):
            clock[0] += 60
        with patch.object(nas_client.time, 'monotonic', lambda: clock[0]), patch.object(client.stopping, 'wait', stay):
            client.tick()  # Everybody still says "moved": the old address comes back.
        self.assertEqual(client.data['host'], 'vpn.example')
        self.assertIn('Endpoint = vpn.example:51820', nas_client.keep.read_tunnel(client.file()))
        client.save(retry=0)
        answers = self.call
        def call(request, host, port, timeout=10, secret=None, label=None, **kwargs):
            self.direction = {'state': 'here'} if port == 9777 else {'state': 'finished', 'move': {'id': 'x', 'host': 'new.example', 'port': 9777, 'udp': 51999}}
            return answers(request, host, port, timeout)
        client.request = call
        with patch.dict(DATA, public_host='new.example', port=9777), patch.object(issue.host, 'interfaces', return_value=[{'interface': 'wg0', 'udp_port': 51999, 'public_key': VPS}]):
            client.tick()
        self.assertEqual((client.data['host'], client.data['port'], client.state), ('new.example', 9777, 'ok'))
        self.assertIn('Endpoint = new.example:51999', nas_client.keep.read_tunnel(client.file()))

    def test_only_its_own_configuration_and_only_signed(self):
        client, ip, key = self.join()
        other = dict(cmd='client_config_v1', public_key=NAS, timestamp=int(nas_client.time.time()), nonce='a' * 32)
        self.assertEqual(self.call(dict(other, signature=nas_client.signed(other, client.data['key'])), 'h', 1)['status'], 'error')
        good = self.call
        client.request = lambda *a, **k: dict(good(*a, **k), mac='0' * 64)
        self.assertIsNone(client.ask('h', 1))
        body = {'cmd': 'agent_register_v2', 'wg_ip': ip, 'public_key': key, 'role': 'gateway', 'timestamp': other['timestamp'], 'nonce': 'b' * 32}
        self.assertEqual(self.call(dict(body, signature=nas_client.signed(body, client.data['key'])), 'h', 1)['status'], 'error')

    def test_signed_config_returns_the_matching_update_channel(self):
        client, _, _ = self.join()
        with patch('version.VERSION', 'beta138.3'):
            with patch.object(nas_client, 'VERSION', 'beta138.2-win'):
                self.assertEqual(client.ask('h', 1)['controller_version'], 'beta138.3')
            with patch.object(nas_client, 'VERSION', '137-win'):
                self.assertEqual(client.ask('h', 1)['controller_version'], version.BETA_BASE)

    def test_updates_itself_from_the_controller(self):
        import base64
        import hashlib
        from modules import agent_update
        client, ip, key = self.join()
        client.tick()
        self.assertEqual(client.controller_version, client_config.sync_version(nas_client.VERSION))
        blob = b'the-windows-package' * 4096  # Under one part.
        digest = hashlib.sha256(blob).hexdigest()
        with patch.object(agent_update, 'package', lambda: (blob, digest)), patch.object(client_config, 'VERSION', '999'):
            answer = client.update_part(0)
            self.assertEqual((answer['version'], answer['size'], answer['sha256']), ('999', len(blob), digest))
            self.assertEqual(base64.b64decode(answer['data']), blob)
            version, content = nas_client.nas_update._collect(client.update_part)  # The whole download assembles and verifies.
            self.assertEqual((version, content), ('999', blob))
            good = self.call  # A package with the wrong signature is refused.
            client.request = lambda *a, **k: dict(good(*a, **k), mac='0' * 64)
            with self.assertRaises(nas_client.nas_update.Failed):
                client.update_part(0)

    def test_the_controller_learns_the_client_version(self):
        client, ip, key = self.join()
        client.tick()  # Each report carries the client's own agent version.
        row = next(r for r in issue.listed() if r['public_key'] == key)
        self.assertEqual(row['agent_version'], nas_client.VERSION)

    def test_an_update_request_without_the_right_key_is_refused(self):
        client, ip, key = self.join()
        body = {'cmd': 'client_update_v1', 'public_key': NAS, 'timestamp': int(nas_client.time.time()), 'nonce': 'd' * 32, 'package': 'windows', 'offset': 0}
        self.assertEqual(self.call(dict(body, signature='0' * 64), 'h', 1)['status'], 'error')

    def test_is_told_at_once(self):
        client, ip, key = self.join(gateway='10.8.0.2')
        self.assertEqual(client.news(), 1)  # Nothing is known yet.
        client.tick()
        client.wake.clear()
        moment = [0.0]
        def hold(known, current, **options):
            return real(known, current, sleep=lambda s: moment.__setitem__(0, moment[0] + s), clock=lambda: moment[0], glance=lambda con: 1, look=options['look'])
        real = client_config.agent_wait.hold
        with patch.object(client_config.agent_wait, 'db_readonly', self.connect), patch.object(client_config.agent_wait, 'hold', hold):
            self.assertEqual((client.news(), client.wake.is_set()), (0.05, False))
            self.assertGreaterEqual(moment[0], 20)
            issue.change(DATA, ip, key, {'label': 'PC', 'gateway': '10.8.0.2', 'gateway_allowed': '192.168.5.0/24', 'dns': '1.1.1.1'})
            self.assertEqual((client.news(), client.wake.is_set()), (1, True))
            client.tick()
            self.assertIn('192.168.5.0/24', self.pc['wgs0'])
            client.wake.clear()
            self.assertEqual((client.news(), client.wake.is_set()), (0.05, False))
            with patch.object(client_config, 'HELD', client_config.threading.BoundedSemaphore(1)):
                client_config.HELD.acquire()
                self.assertEqual((client.news(), client.wake.is_set()), (10, False))
        for answer, pause in (({'status': 'error', 'message': 'unsupported command'}, 10), ({'status': 'error', 'message': 'timed out'}, 10), ([], 10), ({'status': 'ok'}, 10)):
            client.request = lambda *a, **k: answer
            self.assertEqual((client.news(), client.wake.is_set()), (pause, False))
        body = {'cmd': 'client_wait_v1', 'public_key': key, 'timestamp': int(nas_client.time.time()), 'nonce': 'c' * 32, 'version': ''}
        self.assertEqual(self.call(dict(body, signature='0' * 64), 'h', 1)['status'], 'error')

    def test_client_wait_survives_a_device_change_mid_poll(self):
        # A device deleted or re-addressed while a wait is held must not turn the long-poll into a server error.
        with patch.object(client_config, 'authentic', lambda req, purpose: ('PUB', 'k')), \
                patch.object(client_config, 'described', lambda public: (_ for _ in ()).throw(ValueError('changing'))), \
                patch.object(client_config.agent_wait, 'hold', lambda version, getter, **k: getter()):
            reply = client_config.client_wait({'version': 'v1'})
        self.assertEqual(reply, {'status': 'ok', 'version': 'v1'})

    def test_another_address_is_heard_outside_the_tunnel(self):
        client, ip, key = self.join()
        issue.move(DATA, ip, key, '10.8.0.6')
        self.dead.add('10.8.0.1')  # The VPS does not take packets from the earlier address any more.
        client.tick()
        self.assertEqual((client.state, client.data['config']['address']), ('ok', '10.8.0.6'))

    def test_an_older_vps_is_refused(self):
        def old(request, host, port):
            return {k: v for k, v in self.call(request, host, port).items() if k != 'client'}
        with self.assertRaisesRegex(ValueError, 'Hãy nâng VPS'):
            nas_client.Join('h', 1, print, request=old).start()

    def test_wireguard_refuses_a_change(self):
        client, ip, key = self.join(gateway='10.8.0.2')
        before = nas_client.keep.read_tunnel(client.file())
        self.nas_at = '203.0.113.77:5'
        with patch.object(nas_client.subprocess, 'run', side_effect=nas_client.subprocess.CalledProcessError(1, 'wg')), self.assertRaises(nas_client.subprocess.CalledProcessError):
            client.tick()
        self.assertEqual(nas_client.keep.read_tunnel(client.file()), before)
        client.switch(False)
        self.assertEqual(self.pc, {})
        client.tick()
        self.assertEqual((self.pc, client.view()['state']), ({}, 'off'))

    def test_bad_configurations(self):
        good = {'address': '10.8.0.5', 'network': '10.8.0.0/24', 'peers': [{'wg_ip': '10.8.0.1', 'public_key': VPS, 'endpoint': 'a.b:1', 'allowed_ips': ['10.8.0.0/24'], 'keepalive': 25}]}
        nas_client.checked(good)
        for change in ({'endpoint': 'a b:1'}, {'endpoint': 'a:1\nPostUp = x'}, {'public_key': 'x'}, {'allowed_ips': []}, {'allowed_ips': ['x']}, {'keepalive': True}):
            with self.assertRaises((ValueError, TypeError)):
                nas_client.checked(dict(good, peers=[dict(good['peers'][0], **change)]))
        with self.assertRaises(ValueError):
            nas_client.checked(dict(good, address='10.9.0.5'))


class AppliedTests(unittest.TestCase):
    def setUp(self):
        applied._LOOKED.clear(), applied._LATE.clear(), applied._SENT.clear()
        self.lines, self.wanted = [], {'10.8.0.3': ('10.8.0.3/32,192.168.5.0/24', 0)}
        for item in (patch.object(applied, 'note', lambda g, p, text: self.lines.append(text)), patch.object(applied, 'saved', lambda g: self.wanted)):
            item.start()
            self.addCleanup(item.stop)

    def route(self, value, present=True):
        return {'routes': {'10.8.0.3': {'allowed_ips': value, 'present': present}}}

    def test_every_new_value_that_was_fetched(self):
        row = {'wg_ip': '10.8.0.3', 'allowed_ips': '10.8.0.3/32', 'through': ''}
        for peers in ([row], [row], [dict(row, through='1.1.1.1/32')], [dict(row, allowed_ips='10.8.0.3/32,192.168.5.0/24', through='1.1.1.1/32')], []):
            applied.sent('g', {'peers': peers})
        self.assertEqual(len(self.lines), 3)
        self.assertIn('dải đi qua gateway 1.1.1.1/32', self.lines[0])
        self.assertIn('192.168.5.0/24', self.lines[1])
        self.assertIn('gỡ', self.lines[2])

    def test_success_error_and_late(self):
        old, new = self.route('10.8.0.3/32'), self.route('10.8.0.3/32,192.168.5.0/24')
        applied.watch('g', old, old, 1000)
        applied.watch('g', old, old, 1100)
        self.assertEqual(len(self.lines), 1)
        self.assertIn('CHƯA ÁP DỤNG', self.lines[0])
        applied.watch('g', old, new, 1101)
        self.assertIn('THÀNH CÔNG', self.lines[1])
        applied.watch('g', new, dict(new, problems={'10.8.0.3': 'không tạo route {x}'}), 1102)
        self.assertIn('LỖI', self.lines[2])
        applied.watch('g', dict(new, problems={'10.8.0.3': 'x'}), new, 1103)
        self.assertIn('hết lỗi', self.lines[3])
        applied.watch('g', new, self.route('10.8.0.3/32'), 1104)
        self.assertIn('KHÁC', self.lines[4])
        applied.watch('g', {}, new, 1200)  # The first report of an agent is not news.
        self.assertEqual(len(self.lines), 5)


class ByHandTests(AppliedTests):
    """What an agent says about the networks that were set on it."""
    test_every_new_value_that_was_fetched = test_success_error_and_late = None

    def test_news(self):
        row = {'network': '192.168.5.0/24', 'peer': '10.8.0.2', 'state': 'on', 'wanted': '', 'detail': ''}
        using = self.route('10.8.0.3/32')
        report = lambda *rows: dict(using, manual=list(rows))
        applied.watch('g', using, report(row), 1000)  # The first report of this version is not news, and the network is still missing.
        self.assertEqual([l[:12] for l in self.lines], ['CHƯA ÁP DỤNG'])
        self.lines.clear()
        applied.watch('g', report(), report(row), 1001)
        applied.watch('g', report(row), report(dict(row, state='same')), 1002)
        applied.watch('g', report(row), report(dict(row, state='other', wanted='10.8.0.3')), 1003)
        applied.watch('g', report(row), report(dict(row, state='blocked', detail='trùng {x}')), 1004)
        applied.watch('g', report(row), report(), 1005)
        said = [l for l in self.lines if 'CHƯA' not in l]
        for line, words in zip(said, ('đang dùng route thủ công 192.168.5.0/24', 'ĐÃ CÓ RULE THỦ CÔNG', 'không chuyển cho 10.8.0.3', 'LỖI', 'đã xóa route thủ công'), strict=True):
            self.assertIn(words, line)
            line.format(gateway='g', peer='p')
        self.lines.clear()
        held = report(dict(row, state='other', wanted='10.8.0.3'))
        applied.watch('g', held, held, 1200)
        self.assertEqual(self.lines, [])  # The agent keeps it on purpose, so nothing is late.


def threading_wait():
    import threading
    threading.Event().wait(0.02)


if __name__ == '__main__':
    unittest.main()
