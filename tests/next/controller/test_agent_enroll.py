"""The real agent code against this module: python -m unittest test_agent_enroll"""
import json
import os
from pathlib import Path
import sqlite3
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

    def test_limits(self):
        for _ in range(3):
            self.ask()
        with self.assertRaisesRegex(ValueError, 'quá nhiều'):
            self.ask()
        self.ask(source='2.2.2.2')
        with self.assertRaisesRegex(ValueError, 'dải IP'):
            self.ask(ip='10.0.0.1', source='3.3.3.3')
