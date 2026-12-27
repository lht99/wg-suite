import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

import nas_install
import nas_manager as manager
import store


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.started = []
        root = Path(self.tmp.name)
        for item in (patch.object(store, 'ROOT', root), patch.object(store, 'STATE', root), patch('builtins.print'),
                     patch.object(manager, 'start', lambda n, p: self.started.append((n, p))),
                     patch.object(manager, 'port_free', lambda p: p != manager.PORT + 1),
                     patch.object(manager.READER, 'interfaces', return_value=['wg5', 'wg9']),
                     patch.object(nas_install, 'inspect_interface', return_value=('K', ['100.100.100.100'])),
                     patch('socket.create_connection')):
            self.connect = getattr(self, 'connect', socket.create_connection)
            item.start()
            self.addCleanup(item.stop)
        manager.new_code()

    def account(self, **change):
        manager.create_account(dict({'code': manager.CODE, 'username': 'admin', 'password': 'matkhau-123'}, **change))

    def test_account_needs_code_and_is_created_once(self):
        first = manager.CODE
        for change in ({'code': 'x'}, {'password': 'ngan'}, {'username': 'a b'}):
            with self.assertRaises(manager.Invalid):
                self.account(**change)
        self.account()
        self.assertNotIn('matkhau-123', store.manager_path().read_text())
        self.assertTrue(store.Login(store.manager()['auth']).check('admin', 'matkhau-123'))
        self.assertFalse(store.Login(store.manager()['auth']).check('admin', 'sai'))
        with self.assertRaises(manager.Invalid):
            self.account(code=first)

    def test_change_password(self):
        self.account()
        with patch.object(store, 'GUESSES', store.Guesses(5)):
            for form in ({'old': 'sai', 'password': 'matkhau-456'}, {'old': 'matkhau-123', 'password': 'ngan'}, {}):
                with self.assertRaises(manager.Invalid, msg=form):
                    manager.change_password(form, '10.0.0.5')
            manager.change_password({'old': 'matkhau-123', 'password': 'matkhau-456'}, '10.0.0.5')
            manager.check_password('admin', 'matkhau-456', '10.0.0.5')
            with self.assertRaises(manager.Invalid):
                manager.check_password('admin', 'matkhau-123', '10.0.0.5')

    def test_requests_over_the_network(self):
        """Fields of the wrong kind, bodies that are no form and odd headers all get an answer that says so."""
        import http.client
        import threading
        import suite
        server = suite.WebServer(('127.0.0.1', 0), manager.Handler)
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def ask(path, body, **headers):
            with patch('socket.create_connection', self.connect):
                con = http.client.HTTPConnection('127.0.0.1', server.server_address[1], timeout=5)
                con.request('POST', path, body, dict({'X-Setup': '1'}, **headers))
                r = con.getresponse()
                answer = r.status, json.loads(r.read())
                con.close()
                return answer
        good = {'code': manager.CODE, 'username': 'admin', 'password': 'matkhau-123'}
        for change in ({'username': None}, {'username': True}, {'password': None}, {'password': ['matkhau-123']}, {'code': 5}, {'other': {}}):
            status, answer = ask('/api/account', json.dumps(dict(good, **change)))
            self.assertEqual((status, bool(answer['error'])), (400, True), change)
        self.assertIsNone(store.manager())
        for body in ('{', '[]', 'null', '"x"'):
            self.assertEqual(ask('/api/account', body)[0], 400)
        self.assertEqual(ask('/api/account', json.dumps(good))[0], 200)
        self.assertEqual(ask('/api/relay', '{}')[0], 401)
        with patch.object(manager.Handler, 'signed_in', lambda s: True):
            for on in (None, 'x', 1):
                self.assertEqual(ask('/api/relay', json.dumps({'interface': 'wg5', 'on': on}))[0], 400)

    def test_code_changes_after_ten_failures(self):
        first = manager.CODE
        for _ in range(10):
            with self.assertRaises(manager.Invalid):
                self.account(code='x')
        self.assertNotEqual(manager.CODE, first)

    def test_each_interface_gets_its_own_port(self):
        self.account()
        self.assertEqual(manager.add({'interface': 'wg5'}), {'port': manager.PORT + 2})  # +1 is busy.
        for form in ({'interface': 'wg5', 'port': '50000'}, {'interface': 'eth0'}, {'interface': 'wg9', 'port': '80'},
                     {'interface': 'wg9', 'port': str(manager.PORT)}, {'interface': 'wg9', 'port': str(manager.PORT + 2)},
                     {'interface': 'wg9', 'port': str(manager.PORT + 1)}, {'interface': '../x'}):
            with self.assertRaises(manager.Invalid, msg=form):
                manager.add(form)
        self.assertEqual(manager.add({'interface': 'wg9', 'port': '50001'}), {'port': 50001})
        self.assertEqual(self.started, [('wg5', manager.PORT + 2), ('wg9', 50001)])
        a, b = (manager.child_environment(n, p) for n, p in self.started)
        for name in ('NAS_STATE_DIR', 'NAS_WEB_PORT', 'NAS_INTERFACE'):
            self.assertNotEqual(a[name], b[name])

    def test_remove_keeps_data(self):
        self.account()
        manager.add({'interface': 'wg5'})
        folder = store.ROOT / 'wg5'
        folder.mkdir()
        (folder / 'agent.db').write_text('data')
        manager.remove({'interface': 'wg5'})
        self.assertEqual(store.manager()['instances'], [])
        self.assertTrue((folder / 'agent.db').exists())

    def test_scan_reports_state(self):
        self.account()
        manager.add({'interface': 'wg5'})
        self.assertEqual([(r['interface'], r['state']) for r in manager.scan()], [('wg5', 'error'), ('wg9', 'new')])
        with patch.object(manager.READER, 'interfaces', return_value=[]):
            self.assertEqual([r['addresses'] for r in manager.scan()], [None])
