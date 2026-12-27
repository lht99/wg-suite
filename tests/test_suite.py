"""python -m unittest test_suite"""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app/common'))
import suite


class SuiteTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        item = patch.object(suite, 'ROOT', self.root)
        item.start()
        self.addCleanup(item.stop)
        (self.root / 'v2').mkdir()
        (self.root / 'data').mkdir()
        for name in ('settings.json', 'v2/settings.json'):
            (self.root / name).write_text('{"interface": "wg0"}')

    def test_data_left_by_the_move_to_v2(self):
        suite.write({'version': 1, 'mode': 'controller', 'settings': {}, 'edition': 'next', 'folder': 'v2', 'copied': ['data', 'settings.json']})
        names = [item['name'] for item in suite.status()['leftovers']]
        self.assertEqual(names, ['data', 'settings.json'])
        (self.root / 'mine.txt').write_text('unknown file')
        with self.assertRaises(suite.Refused):
            suite.clean({'names': names[:1]})
        suite.clean({'names': names})
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['mine.txt', 'suite.json', 'v2'])
        self.assertTrue((self.root / 'v2/settings.json').is_file())
        self.assertFalse(suite.status()['enabled'])
        with self.assertRaises(suite.Refused):
            suite.clean({'names': []})

    def test_a_damaged_record_cannot_delete_other_folders(self):
        suite.write({'version': 1, 'mode': 'controller', 'settings': {}, 'edition': 'next', 'folder': 'v2', 'copied': ['../outside', '..', 'v2', 'suite.json', 'a/b']})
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
