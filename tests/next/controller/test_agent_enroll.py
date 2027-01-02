"""The real agent code against this module: python -m unittest test_agent_enroll"""
import json
import ipaddress
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import agent_enroll as enroll
import modules

# Both programs have a package named modules; let this one find the files of the agent too.
AGENT = os.environ.get('NAS_APP', str(Path(__file__).resolve().parents[3] / 'app/next/agent'))
sys.path.append(AGENT)
modules.__path__.append(AGENT + '/modules')
import nas_pair

KEY = 'A' * 43 + '='
SECRET = 'm' * 40


class EnrollTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.gateways = str(Path(self.tmp.name) / 'gateway.db')
        con = sqlite3.connect(self.gateways)
        con.execute('CREATE TABLE gateways(id INTEGER PRIMARY KEY, wg_ip TEXT UNIQUE, role TEXT, public_key TEXT UNIQUE, updated INTEGER)')
        con.commit()
        con.close()
        for item in (patch.dict(os.environ, WG_ENROLL_DB=str(Path(self.tmp.name) / 'enroll.db'), WG_AGENT_REGISTRATION_KEY=SECRET),
                     patch.object(nas_pair, 'POLL_SECONDS', 0.02), patch.dict(enroll._PRIVATE, clear=True)):
            item.start()
            self.addCleanup(item.stop)
        self.got = []

    def ask(self, ip='100.100.100.100', key=KEY, source='1.1.1.1'):
        pairing = nas_pair.Pairing('c', 9000, {'wg_ip': ip, 'public_key': key}, self.got.append,
                                   lambda req, host, port: enroll.handle(req, source))
        pairing.start()
        self.addCleanup(pairing.cancelled.set)
        return pairing

    def until(self, test):
        end = time.time() + 5
        while not test() and time.time() < end:
            time.sleep(0.02)
        self.assertTrue(test())

    def rows(self):
        con = sqlite3.connect(self.gateways)
        try:
            return con.execute('SELECT wg_ip,role,public_key FROM gateways').fetchall()
        finally:
            con.close()

    def test_approval(self):
        pairing = self.ask()
        waiting, = enroll.pending()
        self.assertEqual(waiting['code'], pairing.code)
        self.assertEqual((self.got, self.rows()), ([], []))
        enroll.decide(waiting['id'], True, self.gateways)
        self.until(lambda: self.got == [SECRET])
        self.assertEqual(self.rows(), [('100.100.100.100', 'gateway', KEY)])
        self.assertEqual(enroll.pending(), [])

    def test_agent_keeps_the_role_it_already_has(self):
        con = sqlite3.connect(self.gateways)
        con.execute("INSERT INTO gateways(wg_ip,role,public_key,updated) VALUES('100.100.100.100','dual',?,1)", (KEY,))
        con.commit()
        con.close()
        with patch.object(enroll, 'db_readonly', lambda: sqlite3.connect(self.gateways)):
            pairing = self.ask()
            enroll.decide(enroll.pending()[0]['id'], True, self.gateways)
            self.until(lambda: self.got == [SECRET])
        self.assertEqual((pairing.role, self.rows()[0][1]), ('dual', 'dual'))

    def test_a_machine_without_an_address_gets_one(self):
        got = []
        pairing = nas_pair.Pairing('c', 9000, {'wg_ip': '', 'public_key': KEY}, got.append, lambda req, host, port: enroll.handle(req, '1.1.1.1'), want=True)
        pairing.start()
        waiting, = enroll.pending()
        self.assertEqual((waiting['wg_ip'], waiting['code']), ('', pairing.code))
        enroll.assign(waiting['id'], '100.100.100.9', {'address': '100.100.100.9/24'})
        with self.assertRaises(ValueError):
            enroll.assign(waiting['id'], '100.100.100.10', {})
        enroll.unassign(waiting['id'], KEY)
        enroll.assign(waiting['id'], '100.100.100.9', {'address': '100.100.100.9/24'})
        enroll.decide(waiting['id'], True, self.gateways)
        self.until(lambda: got)
        self.assertEqual(json.loads(got[0]), {'key': SECRET, 'tunnel': {'address': '100.100.100.9/24'}})
        self.assertEqual(self.rows(), [('100.100.100.9', 'gateway', KEY)])

    def test_rejection(self):
        pairing = self.ask()
        enroll.decide(enroll.pending()[0]['id'], False, self.gateways)
        self.until(lambda: pairing.state == 'failed')
        self.assertEqual((self.got, self.rows()), ([], []))

    def test_never_takes_over_another_machine(self):
        self.ask()
        enroll.decide(enroll.pending()[0]['id'], True, self.gateways)
        self.ask(key='B' * 42 + 'A=')
        with self.assertRaises(ValueError):
            enroll.decide(enroll.pending()[0]['id'], True, self.gateways)
        self.assertEqual(self.rows(), [('100.100.100.100', 'gateway', KEY)])

    def test_pending_gateway_ip_is_revalidated_before_approval(self):
        self.ask()
        waiting, = enroll.pending()
        con = sqlite3.connect(os.environ['WG_ENROLL_DB'])
        con.execute("UPDATE enroll SET wg_ip=? WHERE id=?", ('100.100.100.0', waiting['id']))
        con.commit(); con.close()
        with self.assertRaisesRegex(ValueError, 'không thuộc dải VPN hợp lệ'):
            enroll.decide(waiting['id'], True, self.gateways, interface='vpntest')
        self.assertEqual(enroll.pending()[0]['id'], waiting['id'])

    def registry_schema(self):
        con = sqlite3.connect(self.gateways)
        con.executescript('''
            CREATE TABLE wg_peer_registry(public_key TEXT PRIMARY KEY, wg_ip TEXT UNIQUE, endpoint TEXT,
                active INTEGER, last_seen INTEGER, removed_at INTEGER);
            CREATE TABLE gateway_peers(id INTEGER PRIMARY KEY AUTOINCREMENT, gateway_ip TEXT, client_ip TEXT,
                enabled INTEGER, updated INTEGER, allowed_ips TEXT, public_key TEXT, UNIQUE(gateway_ip,client_ip));
            CREATE TABLE gateway_peer_denials(gateway_ip TEXT, peer_public_key TEXT, revoked_at INTEGER, reason TEXT,
                PRIMARY KEY(gateway_ip,peer_public_key));
            CREATE TABLE issued_peers(wg_ip TEXT PRIMARY KEY, public_key TEXT, kind TEXT, created INTEGER);
        ''')
        con.commit(); con.close()

    def test_existing_identity_adds_missing_peer_and_registry(self):
        self.registry_schema()
        con = sqlite3.connect(self.gateways)
        con.execute("INSERT INTO wg_peer_registry(public_key,wg_ip,active,last_seen) VALUES(?,?,1,1)", ('C' * 43 + '=', '100.100.100.50'))
        con.commit(); con.close()
        pairing = self.ask()
        waiting, = enroll.pending()
        with patch.object(enroll.peer_issue, 'live', return_value={}), \
                patch.object(enroll.host, 'output') as output:
            enroll.decide(waiting['id'], True, self.gateways, interface='vpntest')
        output.assert_called_once_with('wg', 'set', 'vpntest', 'peer', KEY, 'allowed-ips', '100.100.100.100/32')
        con = sqlite3.connect(self.gateways)
        self.assertEqual(con.execute('SELECT wg_ip,public_key,kind FROM issued_peers').fetchone(), ('100.100.100.100', KEY, 'agent'))
        self.assertEqual(con.execute('SELECT wg_ip,public_key,active FROM wg_peer_registry WHERE public_key=?', (KEY,)).fetchone(), ('100.100.100.100', KEY, 1))
        self.assertEqual(con.execute('SELECT client_ip,enabled FROM gateway_peers WHERE gateway_ip=?', ('100.100.100.100',)).fetchone(), ('100.100.100.50', 1))
        con.close()

    def test_existing_identity_uses_selected_interface_for_peer_install(self):
        self.registry_schema()
        pairing = self.ask()
        waiting, = enroll.pending()
        selected = 'vpntest'
        with patch.object(enroll.peer_issue, 'live', return_value={}) as live, \
                patch.object(enroll.host, 'output') as output:
            enroll.decide(waiting['id'], True, self.gateways, interface=selected)
        live.assert_called_once_with(selected)
        output.assert_called_once_with('wg', 'set', selected, 'peer', KEY,
                                       'allowed-ips', '100.100.100.100/32')
        con = sqlite3.connect(self.gateways)
        self.assertEqual(con.execute(
            'SELECT wg_ip,public_key,active FROM wg_peer_registry WHERE public_key=?',
            (KEY,)).fetchone(), ('100.100.100.100', KEY, 1))
        con.close()

    def test_existing_peer_is_not_added_twice_and_conflict_is_blocked(self):
        self.registry_schema()
        pairing = self.ask()
        waiting, = enroll.pending()
        with patch.object(enroll.peer_issue, 'live', return_value={KEY: [ipaddress.ip_network('100.100.100.100/32')]}), \
                patch.object(enroll.host, 'output') as output:
            enroll.decide(waiting['id'], True, self.gateways, interface='vpntest')
        output.assert_not_called()
        pairing2 = self.ask(key='B' * 42 + 'A=', ip='100.100.100.101')
        waiting2 = enroll.pending()[-1]
        with patch.object(enroll.peer_issue, 'live', return_value={'C' * 43 + '=': [ipaddress.ip_network('100.100.100.101/32')]}), \
                patch.object(enroll.host, 'output') as output:
            with self.assertRaises(ValueError):
                enroll.decide(waiting2['id'], True, self.gateways, interface='vpntest')
        output.assert_not_called()

    def test_existing_peer_with_wide_allowed_ips_is_not_replaced(self):
        self.registry_schema()
        pairing = self.ask()
        waiting, = enroll.pending()
        with patch.object(enroll.peer_issue, 'live', return_value={KEY: [ipaddress.ip_network('100.100.100.0/24')]}), \
                patch.object(enroll.host, 'output') as output:
            with self.assertRaisesRegex(ValueError, 'AllowedIPs'):
                enroll.decide(waiting['id'], True, self.gateways, interface='vpntest')
        output.assert_not_called()
        con = sqlite3.connect(self.gateways)
        self.assertIsNone(con.execute('SELECT wg_ip,public_key,kind FROM issued_peers').fetchone())
        con.close()
    def test_wg_set_error_rolls_back_approval_and_registry(self):
        self.registry_schema()
        pairing = self.ask()
        waiting, = enroll.pending()
        with patch.object(enroll.peer_issue, 'live', return_value={}), \
                patch.object(enroll.host, 'output', side_effect=subprocess.CalledProcessError(1, 'wg')):
            with self.assertRaises(subprocess.CalledProcessError):
                enroll.decide(waiting['id'], True, self.gateways, interface='vpntest')
        self.assertEqual(enroll.pending()[0]['id'], waiting['id'])
        con = sqlite3.connect(self.gateways)
        self.assertEqual(con.execute('SELECT COUNT(*) FROM gateways').fetchone()[0], 0)
        self.assertEqual(con.execute('SELECT COUNT(*) FROM wg_peer_registry').fetchone()[0], 0)
        con.close()

    def test_grant_all_preserves_denial_and_disabled_assignment(self):
        self.registry_schema()
        denied_key, disabled_key, new_key = ('C' * 43 + '=', 'D' * 43 + '=', 'E' * 43 + '=')
        con = sqlite3.connect(self.gateways)
        con.executemany(
            'INSERT INTO wg_peer_registry(public_key,wg_ip,active,last_seen) VALUES(?,?,1,1)',
            [(denied_key, '100.100.100.50'), (disabled_key, '100.100.100.51'), (new_key, '100.100.100.52')])
        con.execute('INSERT INTO gateway_peer_denials VALUES(?,?,?,?)',
                    ('100.100.100.100', denied_key, 1, 'manual_unregister'))
        con.execute('INSERT INTO gateway_peers(gateway_ip,client_ip,enabled,updated,allowed_ips,public_key) '
                    'VALUES(?,?,?,?,?,?)',
                    ('100.100.100.100', '100.100.100.51', 0, 1, '100.100.100.51/32', disabled_key))
        con.commit(); con.close()
        pairing = self.ask()
        waiting, = enroll.pending()
        with patch.object(enroll.peer_issue, 'live', return_value={}), patch.object(enroll.host, 'output'):
            enroll.decide(waiting['id'], True, self.gateways, interface='vpntest')
        con = sqlite3.connect(self.gateways)
        rows = con.execute('SELECT client_ip,enabled,public_key FROM gateway_peers WHERE gateway_ip=? ORDER BY client_ip',
                           ('100.100.100.100',)).fetchall()
        self.assertEqual(rows, [('100.100.100.51', 0, disabled_key), ('100.100.100.52', 1, new_key)])
        con.close()

    def test_limits(self):
        for _ in range(3):
            self.ask()
        with self.assertRaisesRegex(ValueError, 'quá nhiều'):
            self.ask()
        self.ask(source='2.2.2.2')
        with self.assertRaisesRegex(ValueError, 'dải IP'):
            self.ask(ip='10.0.0.1', source='3.3.3.3')
