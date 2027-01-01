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
                     patch.object(manager, 'CHILDREN', {}), patch.object(manager, 'opened', return_value=True),
                     patch.object(manager, 'start', self.start_child),
                     patch.object(manager, 'port_free', lambda p: p != manager.PORT + 1),
                     patch.object(manager.READER, 'interfaces', return_value=['wg5', 'wg9']),
                     patch.object(nas_install, 'inspect_interface', return_value=('K', ['100.100.100.100'])),
                     patch('socket.create_connection')):
            self.connect = getattr(self, 'connect', socket.create_connection)
            item.start()
            self.addCleanup(item.stop)
        manager.new_code()

    def start_child(self, name, port):
        self.started.append((name, port))
        manager.CHILDREN[name] = type('Child', (), {'port': port, 'stop': lambda self: None})()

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

    def test_codes_of_a_phone(self):
        import time
        import totp
        self.account()
        manager.PHONE.update(step=0, wrong=0, until=0)
        now = lambda k=0: totp.code(secret, int(time.time()) // 30 + k)
        with patch.object(store, 'GUESSES', store.Guesses(50)), patch.object(manager.suite, 'tell'):
            with self.assertRaises(manager.Invalid):
                manager.two_factor({'action': 'start', 'password': 'sai'}, 'x')
            secret = manager.two_factor({'action': 'start', 'password': 'matkhau-123'}, 'x')['secret']
            self.assertNotIn('totp', store.manager()['auth'])  # Off until the phone has proved it.
            for wrong in ({}, {'code': 'abcdef'}):
                with self.assertRaises(manager.NeedCode):
                    manager.two_factor({'action': 'on', **wrong}, 'x')
            used = now(-1)
            manager.two_factor({'action': 'on', 'code': used}, 'x')
            auth = store.manager()['auth']
            self.assertEqual(auth['totp'], secret)
            with self.assertRaises(manager.NeedCode):
                manager.second(secret, used)  # Counts once.
            another = totp.new_secret()  # A new phone in the same half minute is not refused.
            manager.second(another, totp.code(another, int(time.time()) // 30 - 1))
            manager.PHONE.update(secret=secret, step=int(time.time()) // 30 - 1)
            login = store.Login(auth)
            import base64
            header = 'Basic ' + base64.b64encode(b'admin:matkhau-123').decode()
            self.assertNotEqual(login.expected(header), header)  # The pages of an interface have no field for a code.
            manager.change_password({'old': 'matkhau-123', 'password': 'matkhau-456'}, 'x')
            self.assertEqual(store.manager()['auth']['totp'], secret)
            with self.assertRaises(manager.Invalid):
                manager.two_factor({'action': 'off', 'password': 'matkhau-456'}, 'x')
            manager.two_factor({'action': 'off', 'password': 'matkhau-456', 'code': now()}, 'x')
            self.assertNotIn('totp', store.manager()['auth'])
            manager.PHONE.update(step=0, wrong=0)
            for _ in range(5):
                with self.assertRaises(manager.NeedCode):
                    manager.second(secret, 'abcdef')
            with self.assertRaisesRegex(manager.NeedCode, '5 phút'):
                manager.second(secret, now())

    def test_controller_asks_for_codes(self):
        import base64
        import time
        import nas_password
        import totp
        self.account()
        manager.write(dict(store.manager(), instances=[{'interface': 'wg5', 'port': 1}]))
        manager.PHONE.update(step=0, wrong=0, until=0)
        manager.PENDING.clear()
        for name in ('wg5', 'gone'):
            (store.ROOT / name).mkdir()
        login = lambda **more: manager.sign_in({'username': 'admin', 'password': 'matkhau-123', **more}, 'x')
        header = 'Basic ' + base64.b64encode(b'admin:matkhau-123').decode()
        with patch.object(store, 'GUESSES', store.Guesses(50)), patch.object(manager.suite, 'tell'):
            store.otp_flag('gone').touch()  # Of an interface that is not used any more.
            login()
            self.assertEqual(store.Login(store.manager()['auth']).expected(header), header)
            self.assertIn('yêu cầu', nas_password.wanted({'need_otp': True}, 'wg5'))
            self.assertEqual(nas_password.wanted({'need_otp': True}, 'wg5'), '')
            self.assertNotEqual(store.Login(store.manager()['auth']).expected(header), header)
            with self.assertRaises(manager.Invalid) as wrong:
                login(password='sai')
            self.assertEqual(wrong.exception.more, {})  # Nothing is shown before the password was right.
            shown = []
            for _ in range(2):
                with self.assertRaises(manager.SetUp) as asked:
                    login()
                shown.append(asked.exception.more['set_up']['secret'])
            self.assertEqual(shown[0], shown[1])
            with self.assertRaises(manager.NeedCode):
                login(code='abcdef')
            step = int(time.time()) // 30
            login(code=totp.code(shown[0], step))
            self.assertTrue(nas_password.report()['otp'])
            with self.assertRaises(manager.NeedCode):
                login()
            off = {'action': 'off', 'password': 'matkhau-123', 'code': totp.code(shown[0], step + 1)}
            with self.assertRaisesRegex(manager.Invalid, 'yêu cầu'):
                manager.two_factor(off, 'x')
            self.assertIn('không còn', nas_password.wanted({}, 'wg5'))
            manager.two_factor(off, 'x')
            login()

    def test_codes_switched_off_from_the_controller(self):
        import nas_password
        self.account()
        plain = store.manager()['auth']
        order = lambda number, at: {'otp_off': {'id': number * 16, 'at': at}}
        def codes(since):
            manager.write(dict(store.manager(), auth=dict(plain, totp='ABC', totp_since=since)))
        def hear(answer):
            nas_password.wanted(answer, 'wg5')
            return nas_password.switch_off(manager.write), 'totp' in store.manager()['auth']
        codes(100)
        for wrong in ({}, {'otp_off': 5}, {'otp_off': {'id': 'x', 'at': 5}}, {'otp_off': {'id': 'a' * 16, 'at': '5'}}):
            self.assertEqual(hear(wrong), (False, True))
        self.assertEqual(hear(order('a', 90)), (False, True))  # Switched on after that order.
        self.assertEqual(hear(order('b', 200)), (True, False))
        self.assertEqual(store.manager()['auth'], plain)
        codes(150)
        self.assertEqual(hear(order('b', 200)), (False, True))  # Every order counts once.
        self.assertEqual(hear(order('c', 200)), (True, False))

    def test_password_order_for_a_gateway(self):
        import hashlib
        import hmac
        import nas_password
        import pairing_crypto
        self.account()
        shared, public = 's' * 40, 'P' * 43 + '='
        own = hmac.new(shared.encode(), ('wg-gateway:' + public).encode(), hashlib.sha256).hexdigest()
        new = store.hash_login('x', 'another password')
        order = lambda number, secret=own, **change: {'password': {'id': number * 16, 'sealed': pairing_crypto.wrap(secret, 'agent-password:' + number * 16, json.dumps({'salt': new['salt'], 'hash': new['hash'], **change}).encode())}}
        for wrong in ({}, {'password': 5}, {'password': {'id': 'x', 'sealed': ''}}, {'password': {'id': 'a' * 16, 'sealed': 'zz'}}, order('a', 'other key'), order('a', hash='short'), order('a', salt=5)):
            self.assertEqual(nas_password.heard(wrong, shared, public), '')
        self.assertFalse(nas_password.take(manager.write))
        for number, key in (('a', shared), ('b', own)):  # Before and after it got a key of its own.
            self.assertTrue(nas_password.heard(order(number), key, public))
            self.assertEqual(nas_password.heard(order(number), key, public), '')
            self.assertTrue(nas_password.take(manager.write))
            self.assertEqual((nas_password.carried_out(), nas_password.heard(order(number), key, public)), (number * 16, ''))
            self.assertTrue(store.Login(store.manager()['auth']).check('admin', 'another password'))

    def test_asking_the_controller_for_a_password(self):
        import nas_password
        self.account()
        with patch.object(manager.suite, 'tell'):
            with self.assertRaisesRegex(manager.Invalid, 'chưa kết nối'):
                manager.ask_help({})
            manager.write(dict(store.manager(), instances=[{'interface': 'wg5', 'port': 1}]))
            first = manager.ask_help({})
            state = lambda: manager.ask_help({'id': first['id']})['state']
            self.assertEqual((manager.ask_help({}), nas_password.asked(), state()), (first, {'id': first['id'], 'code': first['code']}, 'waiting'))
            nas_password.heard({'help_refused': 'other'}, 'k')
            self.assertEqual(state(), 'waiting')
            self.assertIn('từ chối', nas_password.heard({'help_refused': first['id']}, 'k'))
            self.assertEqual((state(), nas_password.asked(), nas_password.heard({'help_refused': first['id']}, 'k')), ('refused', None, ''))
            first = manager.ask_help({})
            with patch.object(nas_password.time, 'time', lambda: 5e9):
                self.assertEqual((state(), nas_password.asked()), ('late', None))
            nas_install.write_record(store.ROOT / nas_password.FILE, {'version': 1, 'id': 'a' * 16, 'salt': '00' * 16, 'hash': 'x'})
            nas_password.take(manager.write)
            self.assertEqual((state(), manager.ask_help({'id': 'unknown'})['state']), ('done', 'late'))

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
            status, answer = ask('/agent/api/account', json.dumps(dict(good, **change)))
            self.assertEqual((status, bool(answer['error'])), (400, True), change)
        self.assertIsNone(store.manager())
        for body in ('{', '[]', 'null', '"x"'):
            self.assertEqual(ask('/agent/api/account', body)[0], 400)
        self.assertEqual(ask('/agent/api/account', json.dumps(good))[0], 200)
        self.assertEqual(ask('/agent/api/relay', '{}')[0], 401)
        with patch.object(manager.Handler, 'signed_in', lambda s: True):
            for on in (None, 'x', 1):
                self.assertEqual(ask('/agent/api/relay', json.dumps({'interface': 'wg5', 'on': on}))[0], 400)

    def test_code_changes_after_ten_failures(self):
        first = manager.CODE
        for _ in range(10):
            with self.assertRaises(manager.Invalid):
                self.account(code='x')
        self.assertNotEqual(manager.CODE, first)

    def test_each_interface_gets_a_private_listener(self):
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
        self.assertEqual(a['NAS_WEB_BIND'], '127.0.0.1')
        self.assertEqual(b['NAS_WEB_BIND'], '127.0.0.1')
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
