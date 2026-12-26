"""python -m unittest test_suite"""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app/common'))
import suite


class SuiteTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for item in (patch.object(suite, 'ROOT', self.root), patch.object(suite, 'hybrid', lambda: True)):
            item.start()
            self.addCleanup(item.stop)
        self.addCleanup(suite.RESTART.clear)
        (self.root / 'settings.json').write_text('{"interface": "wg0"}')
        (self.root / 'data').mkdir()
        (self.root / 'import').mkdir()
        (self.root / 'import/registration.key').write_text('k')
        self.old = sqlite3.connect(self.root / 'data/gateway.db')
        self.addCleanup(self.old.close)
        self.old.execute('PRAGMA journal_mode=WAL')
        self.old.execute('CREATE TABLE t(a)')
        self.old.execute('INSERT INTO t VALUES(1)')
        self.old.commit()
        suite.write({'version': 1, 'mode': 'controller', 'settings': {}, 'edition': 'current', 'folder': ''})

    def passed(self, **extra):
        suite.write(dict(suite.read(), test={'at': int(time.time()), 'ok': True, 'steps': []}, **extra))

    def test_copy_is_complete_and_leaves_the_original(self):
        suite.prepare()
        self.assertEqual(suite.compare(self.root / 'v2/data/gateway.db'), {'t': 1})  # Also what is still in the WAL.
        self.assertEqual(sorted(p.name for p in (self.root / 'v2').iterdir()), ['data', 'settings.json'])
        self.assertEqual(sorted(p.name for p in (self.root / 'v2/data').iterdir()), ['gateway.db'])
        self.assertTrue((self.root / 'import/registration.key').is_file())
        self.old.execute('INSERT INTO t VALUES(2)')
        self.old.commit()
        suite.prepare()
        self.assertEqual(suite.compare(self.root / 'v2/data/gateway.db'), {'t': 2})

    def test_nothing_out_of_order(self):
        for action in (suite.test, suite.switch, suite.go_back, suite.clean):
            with self.assertRaises(suite.Refused):
                action({'names': ['settings.json']})
        (self.root / 'settings.json').write_text('{}')
        with self.assertRaises(suite.Refused):
            suite.prepare()
        self.assertFalse(suite.RESTART.is_set())

    def test_old_or_failed_test_does_not_allow_the_switch(self):
        suite.prepare()
        for result in ({'at': int(time.time()), 'ok': False}, {'at': int(time.time()) - suite.TEST_VALID - 5, 'ok': True}):
            suite.write(dict(suite.read(), test=result))
            with self.assertRaises(suite.Refused):
                suite.switch()
        self.passed()
        suite.prepare()  # A new copy has to be tested again.
        with self.assertRaises(suite.Refused):
            suite.switch()

    def test_switch_confirm_and_clean(self):
        suite.prepare()
        self.passed()
        self.assertTrue(suite.switch()['restart'])
        self.assertTrue(suite.RESTART.is_set())
        self.assertEqual(suite.status()['leftovers'], [])  # Not before the new edition proved itself.
        suite.confirm()
        self.old.close()
        names = [item['name'] for item in suite.status()['leftovers']]
        self.assertEqual(names, ['data', 'settings.json', 'import'])
        (self.root / 'mine.txt').write_text('unknown file')
        with self.assertRaises(suite.Refused):
            suite.clean({'names': names[:1]})
        suite.clean({'names': names})
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['mine.txt', 'suite.json', 'v2'])
        self.assertTrue((self.root / 'v2/settings.json').is_file())
        with self.assertRaises(suite.Refused):
            suite.go_back()
        self.assertFalse(suite.status()['enabled'])

    def test_go_back(self):
        suite.prepare()
        self.passed()
        suite.switch()
        suite.go_back()
        data = suite.read()
        self.assertEqual((data['edition'], data['folder'], 'test' in data), ('current', '', False))

    def test_a_damaged_record_cannot_delete_other_folders(self):
        suite.write(dict(suite.read(), edition='next', folder='v2', copied=['../outside', '..', 'v2', 'suite.json', 'a/b']))
        self.assertEqual(suite.leftovers(suite.read()), [])


class WebServerTests(unittest.TestCase):
    def test_one_visitor_cannot_take_every_thread(self):
        server = suite.WebServer(('127.0.0.1', 0), None, bind_and_activate=False)
        self.addCleanup(server.server_close)
        begun, refused = [], []
        with patch.object(suite.ThreadingHTTPServer, 'process_request', lambda self, request, address: begun.append(address[0])), \
             patch.object(server, 'shutdown_request', refused.append):
            for source, times in (('203.0.113.5', 40), ('127.0.0.1', 60), ('203.0.113.6', 5)):
                for n in range(times):
                    server.process_request(source, (source, n))
        self.assertEqual([begun.count(s) for s in ('203.0.113.5', '127.0.0.1', '203.0.113.6')], [32, 60, 5])
        self.assertEqual(refused, ['203.0.113.5'] * 8)


if __name__ == '__main__':
    unittest.main()
