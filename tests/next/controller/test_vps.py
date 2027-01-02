"""Registry sync, key changes, firewall advice, the TCP server and the web guard."""
import base64
from contextlib import closing
import gzip
import re
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.update(WG_STATE_DIR=ROOT.name, WG_NETWORK='10.8.0.0/24', WG_INTERFACE='wg7', WG_AGENT_REGISTRATION_KEY='s' * 40)
sys.path[:0] = [str(Path(__file__).resolve().parents[3] / p) for p in ('app/next/controller', 'app/common')]
import controller_server
import host
import identities
import main
from modules import gateway_db
from modules.agent_registration import session_key, sign_request
import peer_registry_apply_v2 as registry
import settings
import wg_sync
from wgenv import DATA, DB


def key(n):
    return base64.b64encode(bytes([n]) * 32).decode()


class Case(unittest.TestCase):
    def setUp(self):
        DATA.mkdir(parents=True, exist_ok=True)
        DB.unlink(missing_ok=True)
        gateway_db.init_db()
        self.wg = {key(1): '10.8.0.1/32', key(2): '10.8.0.2/32'}
        def run(command, **_):
            self.assertEqual(command[:3], ['wg', 'show', 'wg7'])
            value = {'allowed-ips': lambda v: v, 'endpoints': lambda v: '203.0.113.9:5', 'latest-handshakes': lambda v: str(int(time.time()) - 5)}[command[3]]
            return SimpleNamespace(stdout=''.join('%s\t%s\n' % (k, value(v)) for k, v in self.wg.items()))
        item = patch('peer_registry_v2.subprocess.run', run)
        item.start()
        self.addCleanup(item.stop)

    def rows(self, query, *args):
        with closing(sqlite3.connect(DB)) as con:
            return con.execute(query, args).fetchall()

    def execute(self, query, *args):
        with closing(sqlite3.connect(DB)) as con, con:
            con.execute(query, args)


class RegistryTests(Case):
    def test_other_allowed_ips_do_not_stop_the_sync(self):
        self.wg.update({key(3): '10.8.0.3/32 192.168.5.0/24', key(4): '0.0.0.0/0', key(5): '(none)', key(6): '10.8.0.6/32 10.8.0.7/32'})
        result = registry.apply()
        self.assertEqual((result['live'], result['skipped']), (3, 3))
        self.assertEqual(self.rows('SELECT wg_ip,role,endpoint FROM gateways ORDER BY wg_ip')[2], ('10.8.0.3', 'client', '203.0.113.9:5'))

    def test_a_new_address_is_logged_with_name_and_ip(self):
        self.wg[key(3)] = '10.8.0.3/32'
        registry.apply()
        self.execute('CREATE TABLE IF NOT EXISTS admin_api_labels (wg_ip TEXT PRIMARY KEY, public_key TEXT NOT NULL, label TEXT NOT NULL)')
        self.execute("INSERT INTO admin_api_labels VALUES('10.8.0.3',?,'Phone')", key(3))
        self.execute("UPDATE gateways SET endpoint='198.51.100.1:7' WHERE wg_ip='10.8.0.3'")
        with patch('builtins.print') as said:
            registry.apply()
        self.assertIn('Phone (10.8.0.3) đổi địa chỉ: 198.51.100.1:7 → 203.0.113.9:5', str(said.call_args_list))

    def test_empty_interface_changes_nothing(self):
        registry.apply()
        self.wg.clear()
        status = wg_sync.once()
        self.assertFalse(status['ok'])
        self.assertIn('Chưa có peer', status['message'])
        self.assertEqual(self.rows('SELECT COUNT(*) FROM wg_peer_registry WHERE active=1'), [(2,)])

    def test_automatic_grants_only_for_gateways_not_managed_on_the_web(self):
        registry.apply()
        self.execute("UPDATE gateways SET role='gateway'")
        self.execute('CREATE TABLE admin_gateway_roles(wg_ip TEXT PRIMARY KEY, public_key TEXT NOT NULL, role TEXT NOT NULL)')
        self.execute("INSERT INTO admin_gateway_roles VALUES('10.8.0.2',?,'gateway')", key(2))
        registry.apply()
        self.assertEqual(self.rows('SELECT gateway_ip,client_ip FROM gateway_peers'), [('10.8.0.1', '10.8.0.2')])

    def test_changed_key_waits_for_the_administrator_and_keeps_denials(self):
        registry.apply()
        self.execute("INSERT INTO gateway_peer_denials VALUES('10.8.0.1',?,1,'x')", key(2))
        self.wg = {key(1): '10.8.0.1/32', key(9): '10.8.0.2/32'}
        self.assertIn('10.8.0.2', wg_sync.once()['message'])
        live = {'10.8.0.1': key(1), '10.8.0.2': key(9)}
        self.assertEqual([c['wg_ip'] for c in identities.changed(live)], ['10.8.0.2'])
        with self.assertRaises(settings.Invalid):  # The old key is still in use.
            identities.replace('10.8.0.2', key(2), key(9), {'10.8.0.2': key(2)})
        with self.assertRaises(settings.Invalid):  # The new key is another machine.
            identities.replace('10.8.0.2', key(2), key(1), {})
        identities.replace('10.8.0.2', key(2), key(9), live)
        self.assertTrue(wg_sync.once()['ok'])
        self.assertEqual(self.rows('SELECT peer_public_key FROM gateway_peer_denials'), [(key(9),)])
        self.assertEqual(identities.changed(live), [])
        self.assertEqual(identities.known('10.8.0.2', key(9))[0], 'same')
        self.assertEqual(identities.known('10.8.0.2', key(2))[0], 'conflict')


class FirewallTests(unittest.TestCase):
    def kind(self, rules, tables=''):
        def output(*command):
            value = rules if command[0] == 'iptables' else tables
            if value is None:
                raise OSError
            return value
        with patch.object(host, 'output', output):
            return host.firewall()

    def test_detection(self):
        self.assertEqual(self.kind('-P INPUT DROP\n-A INPUT -j ufw-before-input\n'), 'ufw')
        self.assertEqual(self.kind('-P INPUT ACCEPT\n', 'table inet firewalld\n'), 'firewalld')
        self.assertEqual(self.kind('-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with x\n'), 'iptables')
        self.assertEqual(self.kind('-P INPUT ACCEPT\n', 'table ip nat\ntable ip filter\ntable ip docker-bridges\n'), 'open')
        self.assertEqual(self.kind('-P INPUT ACCEPT\n', 'table inet mine\n'), 'unknown')
        self.assertEqual(self.kind(None, None), 'unknown')

    def test_commands(self):
        text = host.firewall_help('ufw', 9000, 51820, '203.0.113.7/32')['commands']
        self.assertEqual(text, ['sudo ufw allow from 203.0.113.7/32 to any port 9000 proto tcp', 'sudo ufw allow 51820/udp'])
        self.assertEqual(host.firewall_help('firewalld', 9000, 0)['commands'][-1], 'sudo firewall-cmd --reload')
        self.assertIn('-I INPUT -p tcp --dport 9000', host.firewall_help('iptables', 9000, 0)['commands'][0])
        self.assertEqual(host.firewall_help('unknown', 9000, 5)['commands'], [])


class ServerTests(Case):
    def setUp(self):
        super().setUp()
        registry.apply()
        self.server = controller_server.Server(('127.0.0.1', 0))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, **request):
        return main.ask(self.port, request)

    def sealed(self, env_secret, label, sign_key, **request):
        """A request signed with sign_key, then encrypted with env_secret under `label` (a session id, or the public
        key for a registration), as a 126 agent sends it; the reply is decrypted when it comes back encrypted."""
        import pairing_crypto
        request.update(timestamp=int(time.time()), nonce=os.urandom(16).hex())
        request['signature'] = sign_request(request, sign_key)
        reply = main.ask(self.port, pairing_crypto.sync_seal(env_secret, label, request))
        return pairing_crypto.sync_open(env_secret, label, reply) if isinstance(reply, dict) and reply.get('enc') else reply

    def register(self, secret='s' * 40, ip='10.8.0.1', public=key(1)):
        return self.sealed(secret, public, secret, cmd='agent_register_v2', wg_ip=ip, public_key=public, role='gateway', peers=[])

    def test_unsigned_commands_are_gone(self):
        for command in ('gateway_add', 'gateway_remove', 'gateway_register', 'gateway_export', 'gateway_list', 'dump', 'nodes', 'sync', 'register', 'debug'):
            self.assertEqual(self.ask(cmd=command, gateway='10.8.0.1', client='10.8.0.2')['message'], 'unsupported command')
        self.assertEqual(self.rows('SELECT COUNT(*) FROM gateway_peers'), [(0,)])

    def test_register_and_export(self):
        self.assertIn('decrypt', self.register('x' * 40)['message'])  # A wrong key now fails at decryption, earlier than the signature.
        self.assertIn('pre-provisioned', self.register(public=key(7))['message'])
        self.assertIn('outside', self.register(ip='100.100.100.1')['message'])
        answer = self.register()
        self.assertEqual(answer['status'], 'ok')
        registry.apply()
        sid = answer['session_id']
        export = self.sealed('s' * 40, sid, session_key('s' * 40, sid), cmd='agent_export_v3', gateway_ip='10.8.0.1', session_id=sid)
        self.assertEqual([p['allowed_ips'] for p in export['peers']], ['10.8.0.2/32'])
        self.assertTrue(main.speaks(self.port, 's' * 40, '10.8.0.0/24'))
        self.assertFalse(main.speaks(self.port, 'x' * 40, '10.8.0.0/24'))

    def test_encrypted_sync_round_trip(self):
        import pairing_crypto
        answer = self.register()
        self.assertEqual((answer['status'], answer.get('enc')), ('ok', True))  # The Controller offers encryption.
        self.assertIsInstance(answer.get('controller_wg_ip'), str)  # It also carries its in-tunnel address (may be '' if unset).
        registry.apply()
        sid, secret = answer['session_id'], 's' * 40
        req = {'cmd': 'agent_export_v3', 'gateway_ip': '10.8.0.1', 'session_id': sid,
               'timestamp': int(time.time()), 'nonce': os.urandom(16).hex()}
        req['signature'] = sign_request(req, session_key(secret, sid))
        sealed = self.ask(**pairing_crypto.sync_seal(secret, sid, req))
        self.assertEqual(sealed.get('enc'), 1)  # The answer is encrypted too, not plaintext.
        self.assertNotIn('peers', sealed)  # Nothing readable on the wire.
        export = pairing_crypto.sync_open(secret, sid, sealed)
        self.assertEqual([p['allowed_ips'] for p in export['peers']], ['10.8.0.2/32'])

    def register_v3(self, secret='s' * 40, ip='10.8.0.1', public=key(1)):
        """A 128 registration: offer an ephemeral key and finish the exchange. Returns (answer, session secret)."""
        import pairing_crypto
        priv, pub = pairing_crypto.new_key()
        answer = self.sealed(secret, public, secret, cmd='agent_register_v3', wg_ip=ip, public_key=public,
                             role='gateway', peers=[], eph=pub.hex())
        fs = None
        if answer.get('status') == 'ok' and isinstance(answer.get('eph'), str):
            peer = bytes.fromhex(answer['eph'])
            fs = pairing_crypto.session_dh(priv, peer, pub, peer, answer['session_id'], public)
        return answer, fs

    def test_forward_secrecy_keys_the_session_off_the_long_term_key(self):
        answer, fs = self.register_v3()
        self.assertEqual(answer['status'], 'ok')
        self.assertIsInstance(answer.get('eph'), str)   # The Controller returned its ephemeral.
        self.assertNotEqual(fs, 's' * 40)               # The session secret is not the long-term key.
        registry.apply()
        sid = answer['session_id']
        export = self.sealed(fs, sid, session_key(fs, sid), cmd='agent_export_v3', gateway_ip='10.8.0.1', session_id=sid)
        self.assertEqual([p['allowed_ips'] for p in export['peers']], ['10.8.0.2/32'])
        # A later leak of the long-term key cannot open this session: it no longer keys the traffic.
        leaked = self.sealed('s' * 40, sid, session_key('s' * 40, sid), cmd='agent_export_v3', gateway_ip='10.8.0.1', session_id=sid)
        self.assertNotIn('peers', leaked)
        self.assertIn('decrypt', str(leaked.get('message')))

    def test_a_swapped_ephemeral_cannot_open_the_session(self):
        import pairing_crypto
        answer, fs = self.register_v3()
        registry.apply()
        sid, peer = answer['session_id'], bytes.fromhex(answer['eph'])
        wrong = pairing_crypto.session_dh(pairing_crypto.new_key()[0], peer, b'Z' * 32, peer, sid, key(1))
        self.assertNotEqual(wrong, fs)
        bad = self.sealed(wrong, sid, session_key(wrong, sid), cmd='agent_export_v3', gateway_ip='10.8.0.1', session_id=sid)
        self.assertIn('decrypt', str(bad.get('message')))

    def test_registration_v2_has_no_forward_secrecy_and_still_works(self):
        answer = self.register()  # A 127 agent: agent_register_v2, no ephemeral offered.
        self.assertEqual(answer['status'], 'ok')
        self.assertNotIn('eph', answer)
        registry.apply()
        sid = answer['session_id']
        export = self.sealed('s' * 40, sid, session_key('s' * 40, sid), cmd='agent_export_v3', gateway_ip='10.8.0.1', session_id=sid)
        self.assertEqual([p['allowed_ips'] for p in export['peers']], ['10.8.0.2/32'])

    def test_version_sync_skips_a_resend_but_a_stale_agent_gets_the_truth(self):
        answer, fs = self.register_v3()
        registry.apply()
        sid = answer['session_id']
        full = self.sealed(fs, sid, session_key(fs, sid), cmd='agent_export_v3', gateway_ip='10.8.0.1', session_id=sid)
        self.assertIsInstance(full.get('version'), str)
        again = self.sealed(fs, sid, session_key(fs, sid), cmd='agent_export_v3', gateway_ip='10.8.0.1', session_id=sid, known=full['version'])
        self.assertTrue(again.get('unchanged'))
        self.assertNotIn('peers', again)             # Nothing resent when the list is the same.
        self.assertEqual(again['version'], full['version'])
        stale = self.sealed(fs, sid, session_key(fs, sid), cmd='agent_export_v3', gateway_ip='10.8.0.1', session_id=sid, known='0' * 32)
        self.assertEqual([p['allowed_ips'] for p in stale['peers']], ['10.8.0.2/32'])  # A wrong version still gets the full list.

    def test_plaintext_commands_are_refused_from_126(self):
        answer = self.register()
        plain = self.ask(cmd='agent_export_v3', gateway_ip='10.8.0.1', session_id=answer['session_id'],
                         timestamp=int(time.time()), nonce=os.urandom(16).hex())
        self.assertNotIn('peers', plain)  # A session command in the clear gives no data...
        self.assertIn('126', str(plain.get('message')))  # ...just an upgrade notice.

    def test_silent_and_broken_clients_do_not_block_others(self):
        idle = [socket.create_connection(('127.0.0.1', self.port)) for _ in range(5)]
        broken = socket.create_connection(('127.0.0.1', self.port))
        broken.sendall(b'[[[[\n')
        started = time.monotonic()
        self.assertEqual(self.register()['status'], 'ok')
        self.assertLess(time.monotonic() - started, 3)
        for s in idle + [broken]:
            s.close()

    def test_a_bad_limit_env_does_not_crash(self):
        self.assertEqual(controller_server._limit('X_NOPE_LIMIT', 64, 8), 64)  # unset → default
        with patch.dict(os.environ, {'X_NOPE_LIMIT': 'abc'}):
            self.assertEqual(controller_server._limit('X_NOPE_LIMIT', 64, 8), 64)  # not a number → default
        with patch.dict(os.environ, {'X_NOPE_LIMIT': '5'}):
            self.assertEqual(controller_server._limit('X_NOPE_LIMIT', 64, 8), 8)  # below the floor

    def test_a_busy_source_is_told_why(self):
        sent = []
        sock = type('S', (), {'sendall': lambda self, data: sent.append(data)})()
        with patch.object(controller_server, 'MAX_PER_SOURCE', 1), patch.object(self.server, 'shutdown_request', lambda request: None):
            self.server.open['9.9.9.9'] = 1  # Already at the per-source cap.
            self.server.process_request(sock, ('9.9.9.9', 1234))
        self.assertEqual(sent, [controller_server.BUSY])  # A reason, not a silent drop.
        self.assertGreaterEqual(controller_server.MAX_PER_SOURCE, 8)  # The default is generous for one NAT.


class WaitTests(Case):
    def test_held_until_the_list_changes(self):
        from modules import agent_wait as wait, agent_registration as registration
        master, versions, slept = 's' * 40, ['A', 'A', 'B'], []
        self.execute("INSERT INTO gateways(wg_ip,public_key,role,updated) VALUES(?,?,?,?)",
                     '10.8.0.9', 'K', 'gateway', int(time.time()))

        def ask(token='t' * 40, gateway='10.8.0.9', key=None, clock=lambda: 0, **extra):
            req = dict({'cmd': 'agent_wait_v1', 'gateway_ip': gateway, 'session_id': token, 'timestamp': int(time.time()), 'nonce': os.urandom(16).hex(), 'version': 'A'}, **extra)
            req['signature'] = sign_request(req, key or session_key(master, 't' * 40))
            return wait.agent_wait(req, sleep=slept.append, clock=clock, glance=lambda con: len(slept)), req
        with patch.dict(registration._SESSIONS, {'t' * 40: ('10.8.0.9', 'K', time.time() + 100)}), patch.dict(os.environ, WG_AGENT_REGISTRATION_KEY=master), \
                patch.object(wait, 'db_readonly', lambda: sqlite3.connect(':memory:')), patch.object(wait, 'version', lambda gateway: versions.pop(0) if len(versions) > 1 else versions[0]):
            answer, req = ask()
            self.assertEqual((answer, len(slept)), ({'status': 'ok', 'version': 'B'}, 2))
            self.assertEqual(wait.agent_wait(req), wait.ERROR)  # Replayed.
            versions[:] = ['A', 'B']
            with patch.object(wait, 'signed_list', lambda ip, public, key, req, version: {'status': 'ok', 'for': (ip, public, req['nonce'], version)}):
                answer, req = ask(full=True)
                self.assertEqual(answer['export']['for'], ('10.8.0.9', 'K', req['nonce'], 3))
                versions[:] = ['A']
                self.assertNotIn('export', ask(full=True, clock=iter(range(0, 999, 9)).__next__)[0])
            versions[:] = ['B']
            ticks = iter([0, 5, 6, 30, 31, 32, 33])
            self.assertEqual(ask(version='B', clock=lambda: next(ticks))[0]['version'], 'B')  # Nothing new: still an answer.
            for bad in ({'token': 'x'}, {'gateway': '10.8.0.8'}, {'key': 'wrong'}, {'timestamp': 1}, {'nonce': ''}):
                self.assertEqual(ask(**bad)[0], wait.ERROR, bad)

    def test_looks_only_when_something_was_written(self):
        from modules import agent_wait as wait
        now, looks, seen = [0], [], [1]

        def sleep(seconds):
            now[0] += seconds
            if now[0] > 3.5:
                seen[0] = 2  # Somebody saved something.

        def current():
            looks.append(round(now[0], 2))
            return 'B' if seen[0] == 2 else 'A'
        with patch.object(wait, 'db_readonly', lambda: sqlite3.connect(':memory:')):
            self.assertEqual(wait.hold('A', current, sleep=sleep, clock=lambda: now[0], glance=lambda con: seen[0]), 'B')
            self.assertLess(len(looks), 6)
            self.assertLess(looks[-1], 3.65)
            seen[0], now[0] = 1, 0
            self.assertEqual(wait.hold('A', lambda: 'A', sleep=lambda s: now.__setitem__(0, now[0] + s), clock=lambda: now[0], glance=lambda con: 1), 'A')
            self.assertLess(now[0], wait.HOLD + 0.2)

    def test_glance_sees_the_database_and_the_settings(self):
        from modules import agent_wait as wait
        self.addCleanup(lambda: (settings.STATE / 'settings.json').unlink(missing_ok=True))
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            path = os.path.join(folder, 'g.db')
            writer, reader = sqlite3.connect(path), sqlite3.connect(path)
            writer.execute('CREATE TABLE t(x)')
            first = wait.glance(reader)
            self.assertEqual(wait.glance(reader), first)
            writer.execute('INSERT INTO t VALUES(1)')
            writer.commit()
            second = wait.glance(reader)
            settings.write('settings.json', {'version': 1})
            self.assertEqual(len({first, second, wait.glance(reader)}), 3)
            writer.close()
            reader.close()

    def test_version_follows_the_export(self):
        from modules import agent_wait as wait
        export = {'peers': [{'wg_ip': '10.8.0.2', 'endpoint': 'a:1'}, {'wg_ip': '10.8.0.3', 'endpoint': None}], 'removed': []}
        with patch.object(wait, 'export_gateway', lambda gateway: export):
            first = wait.version('x')
            export['peers'].reverse()
            self.assertEqual(wait.version('x'), first)
            export['peers'][0]['endpoint'] = 'a:2'
            self.assertNotEqual(wait.version('x'), first)


class DnsTests(Case):
    """A DNS server in the network of one gateway is not suggested behind another one."""
    def test_remembered_for_each_gateway(self):
        self.addCleanup(lambda: (settings.STATE / 'settings.json').unlink(missing_ok=True))
        settings.write('settings.json', {'version': 1, 'interface': 'wg0', 'peer_dns': '198.51.100.53'})
        say = lambda ip, default='10.8.0.2': main.dns_of(main.config(), ip, default)
        self.assertEqual((say('10.8.0.2'), say('10.8.0.3')), ('198.51.100.53', '1.1.1.1'))
        main.remember_dns({'gateway': '10.8.0.3', 'dns': '9.9.9.9'})
        main.remember_dns({'gateway': '', 'dns': '8.8.8.8'})
        self.assertEqual((say('10.8.0.2'), say('10.8.0.3')), ('198.51.100.53', '9.9.9.9'))
        with patch.object(main.peer_issue, 'gateways', return_value=[{'wg_ip': '10.8.0.2'}, {'wg_ip': '10.8.0.4'}]), patch.object(main, 'audit'):
            main.set_default_gateway({'wg_ip': '10.8.0.4'})
        self.assertEqual((say('10.8.0.2', '10.8.0.4'), say('10.8.0.4', '10.8.0.4')), ('198.51.100.53', '1.1.1.1'))


class LeaveTests(Case):
    """The old VPS after the end of a move: everything of that Controller goes, the account stays."""
    def setUp(self):
        super().setUp()
        self.addCleanup(lambda: [(settings.STATE / n).unlink(missing_ok=True) for n in ('settings.json', 'move.json', 'move-seen.json')])
        self.data = {'version': 1, 'auth': {'username': 'admin'}, 'web': {'public': True, 'allow': [], 'hosts': []}, 'interface': 'wgs0', 'network': '10.8.0.0/24', 'address': '10.8.0.1',
                     'port': 9555, 'key': 'k' * 40, 'public_host': '203.0.113.5', 'host_only': [], 'peer_dns': '1.1.1.1'}
        settings.write('settings.json', self.data)
        self.move('finished')
        self.saved, self.deleted, self.key = {'wgs0': 'file'}, [], key(77)
        for item in (patch.object(main.wg_tunnel, 'saved', lambda folder: self.saved), patch.object(main.wg_tunnel, 'stop_all'), patch.object(main.wg_tunnel, 'delete', lambda folder, name: self.deleted.append(name)),
                     patch.object(main, 'stop_children'), patch.object(main, 'interface_row', lambda data: {'public_key': self.key, 'udp_port': 1}), patch('builtins.print')):
            item.start()
            self.addCleanup(item.stop)

    def move(self, stage):
        main.mover.write(main.mover.MINE, {'role': 'old', 'id': 'i', 'key': 'x' * 40, 'stage': stage, 'finished': 1, 'expires': 0, 'public_key': 'P', 'wanted': {'host': 'new.example', 'port': 1, 'udp': 2}})

    def test_only_after_the_end_and_with_a_confirmation(self):
        with self.assertRaises(settings.Invalid):
            main.move_leave({})
        self.move('approved')
        with self.assertRaises(settings.Invalid):
            main.move_leave({'confirm': 'XOA'})
        self.assertEqual((settings.read('settings.json'), DB.exists(), self.deleted), (self.data, True, []))

    def test_everything_goes_but_the_account(self):
        main.move_leave({'confirm': 'XOA'})
        self.assertEqual(self.deleted, ['wgs0'])
        self.assertEqual(settings.read('settings.json'), {k: self.data[k] for k in ('version', 'auth', 'web', 'public_host')})
        self.assertFalse(DB.exists() or main.mover.MINE.exists() or main.mover.finished())
        self.assertIsNone(main.config())
        self.assertTrue(main.web_settings()['public'])  # The page stays reachable, also after a restart.

    def test_nothing_is_deleted_when_the_interface_stays_up(self):
        with patch.object(main.wg_tunnel, 'delete', side_effect=main.wg_tunnel.Failed('busy')), self.assertRaisesRegex(settings.Invalid, 'Chưa xóa gì'):
            main.move_leave({'confirm': 'XOA'})
        self.assertEqual((settings.read('settings.json'), DB.exists(), main.mover.finished()), (self.data, True, True))

    def test_an_interface_made_elsewhere_is_not_offered_again(self):
        self.saved = {}
        main.move_leave({'confirm': 'XOA'})
        self.assertEqual(self.deleted, [])
        rows = [{'interface': 'wg0', 'public_key': self.key, 'networks': [{'ip': '10.8.0.1'}]}, {'interface': 'wg1', 'public_key': key(78), 'networks': [{'ip': '10.9.0.1'}]}]
        form = {'interface': 'wg0', 'network': '10.8.0.0/24', 'public_host': '203.0.113.5', 'port': '9555'}
        with patch.object(host, 'interfaces', lambda: rows):
            with self.assertRaisesRegex(settings.Invalid, 'new.example'):
                main.candidate(form)
            self.assertEqual(main.candidate(dict(form, interface='wg1', network='10.9.0.0/24'))['interface'], 'wg1')

    def in_use(self):
        main.mover.cancel()
        main.BACKED.clear()
        self.addCleanup(main.BACKED.clear)
        for item in (patch.object(main, 'start_children'), patch.object(main.wg_tunnel, 'restore'), patch.object(main.peer_issue, 'keep')):
            item.start()
            self.addCleanup(item.stop)

    def test_stop_managing_needs_a_word_and_a_fresh_backup(self):
        self.in_use()
        for form, backed in (({}, 0), ({'confirm': 'XOA'}, None), ({'confirm': 'XOA'}, main.BACKUP_VALID + 9)):
            main.BACKED.clear()
            if backed is not None:
                main.BACKED['at'] = main.time.monotonic() - backed
            with self.assertRaises(settings.Invalid):
                main.stop_managing(form)
        main.BACKED['at'] = main.time.monotonic()
        main.mover.write(main.mover.MINE, {'role': 'new', 'stage': 'running'})
        with self.assertRaisesRegex(settings.Invalid, 'VPS cũ'):
            main.stop_managing({'confirm': 'XOA'})
        self.assertEqual((settings.read('settings.json'), DB.exists(), self.deleted), (self.data, True, []))

    def test_stop_managing(self):
        for saved, deleted in (({'wgs0': 'file'}, ['wgs0']), ({}, [])):
            with self.subTest(saved=saved):
                self.deleted.clear()
                settings.write('settings.json', self.data)
                gateway_db.init_db()
                self.in_use()
                self.saved, main.BACKED['at'] = saved, main.time.monotonic()
                main.mover.write(main.mover.MINE, {'role': 'old', 'id': 'i', 'stage': 'offered', 'expires': 0})  # A backup leaves this.
                main.stop_managing({'confirm': 'XOA'})
                self.assertEqual(self.deleted, deleted)
                self.assertEqual(settings.read('settings.json'), {k: self.data[k] for k in ('version', 'auth', 'web', 'public_host')})  # It may be managed again.
                self.assertFalse(DB.exists() or main.mover.MINE.exists() or main.BACKED)

    def test_stop_managing_keeps_everything_when_the_interface_stays(self):
        self.in_use()
        main.BACKED['at'] = main.time.monotonic()
        with patch.object(main.wg_tunnel, 'delete', side_effect=main.wg_tunnel.Failed('busy')), self.assertRaisesRegex(settings.Invalid, 'Chưa xóa gì'):
            main.stop_managing({'confirm': 'XOA'})
        main.start_children.assert_called_once()
        self.assertEqual((settings.read('settings.json'), DB.exists()), (self.data, True))

    def test_stopped_in_the_middle(self):
        settings.write('settings.json', {'version': 1, 'auth': {}})
        main.finish_leaving()
        self.assertFalse(DB.exists() or main.mover.MINE.exists())


class WebTests(Case):
    def setUp(self):
        super().setUp()
        for name in ('settings.json', 'web.json'):
            (settings.STATE / name).unlink(missing_ok=True)
        settings._FAILED.clear()
        main.new_code()
        self.start(False)

    def start(self, public):
        port = host.random_port()
        with patch.object(main, 'web_settings', lambda: {'public': public, 'allow': [], 'hosts': ['vpn.example.com']}), patch.object(host, 'public_address', lambda: ('203.0.113.5', True)):
            self.server = main.open_web(port)
        self.port = port
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, method, path, body=None, headers=None, secure=False):
        context = ssl._create_unverified_context()
        con = (http.client.HTTPSConnection('127.0.0.1', self.port, timeout=5, context=context) if secure
               else http.client.HTTPConnection('127.0.0.1', self.port, timeout=5))
        try:
            base = {'X-Setup': '1', 'X-Admin-Request': '1', 'Content-Type': 'application/json'}
            if path not in ('/ready', '/guide', '/guide.js') and not path.startswith('/controller/'):
                path = '/controller' + path
            con.request(method, path, None if body is None else json.dumps(body), dict(base, **(headers or {})))
            response = con.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data.startswith((b'{', b'[')) else data, response.getheader('Set-Cookie', '')
        finally:
            con.close()

    def account(self, secure=False):
        status, _, cookie = self.call('POST', '/api/account', {'code': main.CODE, 'username': 'admin', 'password': 'long enough 1'}, secure=secure)
        self.assertEqual(status, 200)
        return cookie

    def test_one_connection_for_many_questions(self):
        con = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        self.addCleanup(con.close)
        def ask(method, path, body=None, **headers):
            if not path.startswith('/controller/'):
                path = '/controller' + path
            con.request(method, path, body, dict({'X-Setup': '1'}, **headers))
            r = con.getresponse()
            return r, r.read()
        r, page = ask('GET', '/settings', **{'Accept-Encoding': 'gzip, br'})
        first = con.sock
        page = gzip.decompress(page).decode()
        self.assertEqual((r.getheader('Cache-Control'), r.getheader('Content-Encoding')), ('no-store', 'gzip'))
        address = re.search(r'src="(/controller/peerconfig\.js\?v=[0-9a-f]{16})"', page)[1]
        r, plain = ask('GET', address)
        self.assertIn('immutable', r.getheader('Cache-Control'))
        self.assertEqual(plain, (Path(main.HERE) / 'peerconfig.js').read_bytes())
        self.assertNotIn('immutable', ask('GET', '/peerconfig.js?v=0')[0].getheader('Cache-Control'))
        self.assertEqual(ask('GET', '/api/state')[0].getheader('Content-Encoding'), None)
        self.assertIs(con.sock, first)
        r, _ = ask('POST', '/api/login', b'GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n', **{'X-Setup': '0'})  # A refused body is not the next question.
        self.assertEqual((r.status, r.getheader('Connection')), (403, None))
        self.assertEqual(json.loads(ask('GET', '/api/state')[1])['step'], 'account')
        self.assertEqual(ask('POST', '/api/login', b'{}')[0].status, 400)
        self.assertIs(con.sock, first)
        self.assertEqual(ask('POST', '/api/login', b'x' * 20000)[0].getheader('Connection'), 'close')  # Not read.
        ask('GET', '/api/state')
        self.server.leaving = True
        self.assertEqual(ask('GET', '/api/state')[0].getheader('Connection'), 'close')

    def test_an_unforeseen_error_still_has_an_answer(self):
        cookie = {'Cookie': self.account().split(';')[0]}
        self.assertIn('/24', self.call('POST', '/api/make-interface', {'address': '10.66.0.1', 'udp_port': '53001'}, cookie)[1]['error'])
        self.addCleanup(lambda: (settings.STATE / 'settings.json').unlink(missing_ok=True))
        settings.write('settings.json', dict(settings.read('settings.json'), interface='wg0', network='10.8.0.0/24', address='10.8.0.1'))
        with patch.object(main.mover, 'finished', lambda: False), patch.object(main, 'GETS', {'/api/issued': lambda: [][1]}), patch.object(main.admin_api.Store, 'peers', lambda s: [][1]), patch('traceback.print_exc'):
            for path in ('/api/issued', '/admin/v1/peers'):
                status, answer, _ = self.call('GET', path, headers=cookie)
                self.assertEqual((status, 'IndexError' in answer['error']), (500, True), path)

    def test_fields_of_the_wrong_kind_change_nothing(self):
        form = {'label': 'a', 'port': 5, 'gateways': ['x'], 'pause': False, 'dns': None}
        self.assertEqual(main.typed('/x', form), {'label': 'a', 'port': 5, 'gateways': ['x'], 'pause': False})
        for bad in ({'label': ['a']}, {'label': True}, {'label': 5}, {'port': True}, {'port': 1.5}, {'gateways': 'x'}, {'gateways': [1]}, {'pause': 'yes'}, {'once': 1}, {'other': {}}):
            with self.assertRaises(settings.Invalid):
                main.typed('/x', bad)
        for path, name in main.MUST_SAY.items():  # Without it the opposite would be done.
            for given in ({}, {name: None}):
                with self.assertRaises(settings.Invalid):
                    main.typed(path, given)
            self.assertEqual(main.typed(path, {name: False}), {name: False})
        for name, fine in (('10.0.0.999', False), ('1.5', False), ('5', False), ('10.0.0.9', True), ('vpn.example.com', True), ('a.b2', True)):
            if fine:
                self.assertEqual(settings.host(name), name)
            else:
                with self.assertRaises(settings.Invalid):
                    settings.host(name)
        for path in ('/api/account', '/api/login'):
            self.assertEqual(self.call('POST', path, {'code': main.CODE, 'username': None, 'password': 'long enough 1'})[0], 400)
        self.assertIsNone(settings.read('settings.json'))

    def test_first_answers_come_with_the_page(self):
        cookie = {'Cookie': self.account().split(';')[0]}
        self.addCleanup(lambda: (settings.STATE / 'settings.json').unlink(missing_ok=True))
        settings.write('settings.json', dict(settings.read('settings.json'), interface='wg0', network='10.8.0.0/24', address='10.8.0.1'))
        said = {'/api/move': lambda: {'move': '</script><script>alert(1)'}, '/api/overview': lambda: time.sleep(1), '/api/wireguard': lambda: 1 / 0, '/api/issued': lambda: {'peers': []}}
        with patch.object(main, 'GETS', said), patch.dict(main.FIRST, settings=tuple(said) + ('/api/state', '/admin/v1/nothing')), patch.object(main, 'FIRST_WAIT', 0.3), \
                patch.object(main.mover, 'finished', lambda: False), patch('builtins.print'):
            began = time.monotonic()
            page = self.call('GET', '/settings', headers=cookie)[1].decode()
            self.assertLess(time.monotonic() - began, 0.9)
            text = re.search(r'<script type="application/json" id="first">(.*?)</script>', page)[1]
            self.assertEqual(json.loads(text), {'/api/move': said['/api/move'](), '/api/issued': {'peers': []}, '/api/state': {'step': 'done', 'version': main.version.VERSION}})
            self.assertLess(page.index('id="first"'), page.index('/first.js'))
            self.assertEqual(self.call('GET', '/api/together?settings', headers=cookie)[1], json.loads(text))
            self.assertEqual(self.call('GET', '/api/together?x', headers=cookie)[0], 404)
            self.assertEqual(self.call('GET', '/api/together?settings')[0], 401)
            self.assertNotIn('id="first"', self.call('GET', '/settings')[1].decode())  # Not signed in.
            self.assertEqual(self.call('GET', '/', headers=dict(cookie, Host='evil.example'))[0], 403)

    def test_change_password_ends_other_sessions(self):
        first = self.account()
        other = self.call('POST', '/api/login', {'username': 'admin', 'password': 'long enough 1'})[2]
        change = lambda cookie, old, new: self.call('POST', '/api/password', {'old': old, 'password': new}, {'Cookie': cookie.split(';')[0]})
        self.assertEqual(change('', 'long enough 1', 'long enough 2')[0], 401)
        self.assertEqual(change(first, 'wrong', 'long enough 2')[0], 400)
        self.assertEqual(change(first, 'long enough 1', 'short')[0], 400)
        status, _, now = change(first, 'long enough 1', 'long enough 2')
        self.assertEqual(status, 200)
        for cookie, answer in ((first, 401), (other, 401), (now, 200)):
            self.assertEqual(self.call('GET', '/api/suite', headers={'Cookie': cookie.split(';')[0]})[0], answer)
        self.assertEqual(self.call('POST', '/api/login', {'username': 'admin', 'password': 'long enough 1'})[0], 400)
        self.assertEqual(self.call('POST', '/api/login', {'username': 'admin', 'password': 'long enough 2'})[0], 200)

    def test_invented_addresses_do_not_give_more_tries(self):
        self.account()
        guess = lambda n, password='wrong': self.call('POST', '/api/login', {'username': 'admin', 'password': password}, {'Cf-Connecting-Ip': '198.51.100.%d' % n})
        for n in range(30):
            guess(n)
        self.assertIn('quá nhiều', guess(99, 'long enough 1')[1]['error'])
        self.assertEqual(self.call('POST', '/api/login', {'username': 'admin', 'password': 'long enough 1'})[0], 200)  # Through SSH.

    def test_nothing_is_open_before_sign_in(self):
        for path in ('/api/scan', '/api/overview', '/api/requests'):
            self.assertEqual(self.call('GET', path)[0], 401)
        for path in ('/api/backup', '/api/share-peer', '/api/peer-config', '/api/pause-peer', '/api/install', '/api/check', '/api/key', '/api/approve', '/api/settings', '/api/logout'):
            self.assertEqual(self.call('POST', path, {})[0], 401)
        for path in ('/admin/v1/peers', '/admin/v1/health'):
            self.assertEqual(self.call('GET', path)[0], 401)
        self.assertEqual(self.call('POST', '/api/account', {'code': '0', 'username': 'a', 'password': 'long enough 1'})[0], 400)
        self.assertIsNone(settings.read('settings.json'))

    def test_share_page_opens_from_another_site_but_only_on_known_names(self):
        status, body, _ = self.call('GET', '/share', headers={'Sec-Fetch-Site': 'cross-site'})
        self.assertEqual((status, b'/api/share' in body), (200, True))
        self.assertEqual(self.call('GET', '/share', headers={'Host': 'evil.example'})[0], 403)
        self.assertEqual(self.call('POST', '/api/share', {'token': 'x' * 43, 'open': True})[0], 401)  # Not installed.

    def test_main_page_with_parameters(self):
        cookie = {'Cookie': self.account().split(';')[0]}
        with patch.object(main, 'config', return_value={'web': {}}):
            for path in ('/', '/?nas=10.8.0.2', '/?utm_source=x'):
                self.assertEqual(self.call('GET', path, headers=cookie)[0], 200, path)

    def test_account_can_be_created_once(self):
        cookie = self.account().split(';')[0]
        self.assertEqual(self.call('GET', '/api/state', headers={'Cookie': cookie})[1], {'step': 'install', 'version': main.version.VERSION})
        self.assertEqual(self.call('POST', '/api/account', {'code': main.CODE, 'username': 'b', 'password': 'long enough 1'})[0], 400)
        self.assertEqual(self.call('GET', '/admin/v1/peers', headers={'Cookie': cookie})[0], 401)
        self.assertEqual(self.call('POST', '/api/logout', {}, {'Cookie': cookie})[0], 200)
        self.assertEqual(self.call('GET', '/api/state', headers={'Cookie': cookie})[1], {'step': 'login'})

    def test_requests_from_other_sites(self):
        self.account()
        self.assertEqual(self.call('GET', '/api/state', headers={'Host': 'evil.example'})[0], 403)
        self.assertEqual(self.call('GET', '/api/state', headers={'Host': 'vpn.example.com'})[0], 200)
        self.assertEqual(self.call('GET', '/api/state', headers={'Origin': 'http://evil.example'})[0], 403)
        self.assertEqual(self.call('POST', '/api/account', {}, {'X-Setup': ''})[0], 403)

    def test_domain_from_the_stack_works_before_installation(self):
        tunnel = {'Host': 'admin.example.net', 'Origin': 'https://admin.example.net', 'X-Forwarded-Proto': 'https', 'Cf-Connecting-Ip': '198.51.100.1'}
        self.account()
        self.assertEqual(self.call('GET', '/', headers=tunnel)[0], 403)
        (settings.STATE / 'settings.json').unlink()
        with patch.object(main, 'STACK_HOSTS', {'admin.example.net'}):
            self.assertEqual(self.call('GET', '/', headers=tunnel)[0], 200)
            form = {'code': main.CODE, 'username': 'admin', 'password': 'long enough 1'}
            self.assertIn('Secure', self.call('POST', '/api/account', form, tunnel)[2])
            for _ in range(5):
                self.call('POST', '/api/login', {'username': 'admin', 'password': 'x'}, tunnel)
            self.assertEqual(self.call('POST', '/api/login', form, tunnel)[0], 400)  # Only this visitor is locked.
            self.assertEqual(self.call('POST', '/api/login', form, dict(tunnel, **{'Cf-Connecting-Ip': '198.51.100.2'}))[0], 200)
            self.assertEqual(self.call('GET', '/', headers={'Host': 'evil.example'})[0], 403)

    def test_domain_used_with_the_setup_code_is_remembered(self):
        self.addCleanup(main.TRUSTED.clear)
        mine, other = {'Host': 'mine.example'}, {'Host': 'other.example'}
        form = {'code': '0', 'username': 'admin', 'password': 'long enough 1'}
        self.assertEqual(self.call('POST', '/api/account', form, other)[0], 400)
        self.assertEqual(self.call('POST', '/api/account', dict(form, code=main.CODE), mine)[0], 200)
        self.assertEqual(self.call('GET', '/api/state', headers=mine)[0], 200)
        self.assertEqual(self.call('GET', '/api/state', headers=other)[0], 403)
        self.assertEqual(settings.read('settings.json')['trusted'], ['mine.example'])

    def test_wrong_passwords_lock(self):
        self.account()
        for _ in range(5):
            self.assertIn('không đúng', self.call('POST', '/api/login', {'username': 'admin', 'password': 'x'})[1]['error'])
        self.assertIn('quá nhiều', self.call('POST', '/api/login', {'username': 'admin', 'password': 'long enough 1'})[1]['error'])

    def test_public_page_uses_https(self):
        self.start(True)
        self.assertIn('Secure', self.account(secure=True))
        self.assertNotIn('Secure', self.call('GET', '/api/state')[2])  # Plain HTTP stays possible from the VPS itself.
        with patch.object(main.ipaddress, 'ip_address', lambda v, real=main.ipaddress.ip_address: SimpleNamespace(is_loopback=False) if v == '127.0.0.1' else real(v)):
            con = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
            con.request('GET', '/', headers={'Host': '203.0.113.5:%d' % self.port})
            answer = con.getresponse()
            self.assertEqual((answer.status, answer.getheader('Location')), (308, 'https://203.0.113.5:%d/' % self.port))
            con.close()

    def test_damaged_settings_never_reopen_the_installer(self):
        (settings.STATE / 'settings.json').write_text('{')
        self.assertEqual(self.call('POST', '/api/account', {'code': main.CODE, 'username': 'a', 'password': 'long enough 1'})[0], 500)
        self.assertEqual((settings.STATE / 'settings.json').read_text(), '{')


if __name__ == '__main__':
    unittest.main()
