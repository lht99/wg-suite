"""python -m unittest test_suite"""
import http.client
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import sys
import tempfile
import threading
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


class FileTests(unittest.TestCase):
    def test_read_while_it_is_replaced(self):
        """Two processes share these files. Windows refuses both sides for a moment."""
        with tempfile.TemporaryDirectory() as folder:
            path, wrong, stop = Path(folder) / 'a.json', [], threading.Event()
            path.write_text('0' * 2000)

            def read():
                while not stop.is_set():
                    try:
                        if len(set(suite.read_text(path))) != 1:
                            wrong.append('mixed')
                    except OSError as exc:
                        wrong.append(exc)
                    stop.wait(0.001)  # Pages ask often, not without a pause.
            readers = [threading.Thread(target=read) for _ in range(3)]
            for reader in readers:
                reader.start()
            try:
                for n in range(300):
                    new = path.with_name('new')
                    new.write_text(str(n % 10) * 2000)
                    suite.put_in_place(new, path)
            finally:
                stop.set()
                for reader in readers:
                    reader.join()
            self.assertEqual(wrong, [])


class WebServerTests(unittest.TestCase):
    def test_reason_arrives_although_the_body_was_not_read(self):
        class Refuse(BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(413)
                self.send_header('Content-Length', '3')
                self.end_headers()
                self.wfile.write(b'why')

            def log_message(self, *args):
                pass
        server = suite.WebServer(('127.0.0.1', 0), Refuse)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        for size in (10, 20000, 400000):
            for _ in range(10):
                client = http.client.HTTPConnection('127.0.0.1', server.server_address[1], timeout=5)
                client.request('POST', '/', b'x' * size)
                answer = client.getresponse()
                self.assertEqual((answer.status, answer.read()), (413, b'why'), size)
                client.close()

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
