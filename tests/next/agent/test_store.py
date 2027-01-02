import base64
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import healthcheck
import main
import store

IDENTITY = {'version': 1, 'interface': 'wg5', 'wg_ip': '100.100.100.100', 'public_key': 'K'}
CONFIG = {'interface': 'wg5', 'wg_ip': '100.100.100.100', 'controller': '10.0.0.1', 'port': 9000}
PEER = {'a': {'wg_ip': '100.100.100.5', 'allowed_ips': '100.100.100.5/32', 'endpoint': None}}


def basic(text):
    return 'Basic ' + base64.b64encode(text.encode()).decode()


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for item in (patch.object(store, 'STATE', Path(self.tmp.name)), patch.object(store, '_LAST_DESIRED', None)):
            item.start()
            self.addCleanup(item.stop)

    def install(self, identity=IDENTITY, **kwargs):
        store.install(CONFIG, 'active', identity, PEER, **kwargs)

    def test_install_creates_database_used_by_the_agent(self):
        self.assertFalse(store.configured())
        self.install(managed={'a'}, history={'a': {'last_handshake': 5}})
        self.assertTrue(store.configured())
        self.assertEqual(store.load_config(), CONFIG)
        self.assertEqual(store.load_managed_keys(), {'a'})
        self.assertEqual(store.load_endpoint_history(), {'a': {'last_handshake': 5}})

    def test_ownership_survives_edit_but_not_another_interface(self):
        self.install()
        store.save_managed_keys({'a'})
        self.install()
        self.assertEqual(store.load_managed_keys(), {'a'})
        self.install(dict(IDENTITY, public_key='other'))
        self.assertEqual(store.load_managed_keys(), set())

    def test_peer_changes_are_recorded_once(self):
        self.install()
        changed = {'a': dict(PEER['a'], allowed_ips='100.100.100.5/32,10.9.0.0/24')}
        for desired in (PEER, changed, changed, {}):
            store.record_desired(desired)
        peers, events = store.snapshot()
        self.assertEqual(peers, [])
        text = [e['event'] for e in events]
        self.assertEqual(sum('Đổi AllowedIPs' in t for t in text), 1)
        self.assertEqual(sum('Controller bỏ ' in t for t in text), 1)

    def test_settings_page_says_the_same_as_the_overview(self):
        import nas_database
        import nas_traffic_view
        with patch.dict(CONFIG, sync_interval=2):
            self.install()
        store.record_desired({'a': dict(PEER['a'], allowed_ips='100.100.100.5/32,10.9.0.0/24')})
        live = {'public_key': 'a', 'ip': '100.100.100.5', 'name': '<Phone>', 'through': '1.1.1.1/32', 'wireguard': '203.0.113.7:5', 'allowed_ips': '10.9.0.0/24,100.100.100.5/32'}
        page, overview = nas_database.page([live]).decode(), nas_traffic_view.render([live], 1000)
        for text in ('100.100.100.5/32, 10.9.0.0/24', '1.1.1.1/32', '203.0.113.7:5', '&lt;Phone&gt;'):
            self.assertIn(text, page)
            self.assertIn(text, overview)
        self.assertIn('✓ Khớp', page)
        self.assertIn('Khác: đang dùng 100.100.100.5/32<', nas_database.page([dict(live, allowed_ips='100.100.100.5/32')]).decode())
        self.assertIn('Chờ áp dụng', nas_database.page([]).decode())

    def test_login(self):
        login = store.Login(store.hash_login('admin', 'matkhau-123'))
        good = basic('admin:matkhau-123')
        for _ in range(2):
            self.assertEqual(login.expected(good), good)
        for bad in ('', 'Basic !!', basic('admin:sai'), basic('root:matkhau-123'), basic('admin')):
            self.assertNotEqual(login.expected(bad), bad)

    def test_guessing_is_stopped_but_not_who_is_already_in(self):
        login = store.Login(store.hash_login('admin', 'matkhau-123'))
        good = basic('admin:matkhau-123')
        self.assertEqual(login.expected(good), good)
        for n in range(12):
            login.expected(basic('admin:sai%d' % n))
        self.assertEqual(login.expected(good), good)
        login.accepted = None
        self.assertNotEqual(login.expected(good), good)  # Not even the right one while the minute lasts.
        login.use(store.hash_login('admin', 'another-456'))
        self.assertNotEqual(login.expected(good), good)
        with patch.object(store, 'GUESSES', store.Guesses(5)):
            fresh = store.Login(store.hash_login('admin', 'matkhau-123'))
            for _ in range(5):
                self.assertFalse(fresh.check('admin', 'sai', '10.0.0.5'))
            with self.assertRaises(store.TooMany):
                fresh.check('admin', 'matkhau-123', '10.0.0.5')
            self.assertTrue(fresh.check('admin', 'matkhau-123', '10.0.0.6'))

    def test_sessions_end_with_time_and_with_the_password(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(store, 'ROOT', Path(tmp)):
            save = lambda password: store.manager_path().write_text(json.dumps({'version': 1, 'auth': store.hash_login('admin', password), 'instances': []}))
            save('matkhau-123')
            cookie = store.COOKIE + '=' + store.new_session('secret')
            self.assertTrue(store.session_ok('a=b; ' + cookie, 'secret'))
            for bad in ('', store.COOKIE + '=secret', cookie + '0', cookie.replace('=', '=9', 1), store.COOKIE + '=.', store.COOKIE + '=\u0661.x'):
                self.assertFalse(store.session_ok(bad, 'secret'), bad)
            self.assertFalse(store.session_ok(cookie, 'other'))
            self.assertFalse(store.session_ok(cookie, ''))
            with patch.object(store.time, 'time', lambda end=store.time.time() + store.SESSION_SECONDS + 5: end):
                self.assertFalse(store.session_ok(cookie, 'secret'))
            save('another-456')
            self.assertFalse(store.session_ok(cookie, 'secret'))

    def test_logout_epoch_revokes_a_copied_cookie(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(store, 'ROOT', Path(tmp)):
            store.manager_path().write_text(json.dumps({'version': 1, 'auth': store.hash_login('admin', 'matkhau-123'), 'instances': [], 'session_epoch': 0}))
            cookie = store.COOKIE + '=' + store.new_session('secret')
            self.assertTrue(store.session_ok(cookie, 'secret'))
            store.revoke_sessions()
            self.assertFalse(store.session_ok(cookie, 'secret'))


class StartTests(unittest.TestCase):
    def test_target(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(store, 'STATE', Path(tmp)), \
             patch.object(store, 'ROOT', Path(tmp)), patch.object(main, 'HERE', Path(tmp)), patch.dict(os.environ):
            os.environ.pop('NAS_CHILD', None)
            self.assertEqual(main.target(), 'nas_manager.py')
            (Path(tmp) / 'config.json').write_text('{}')
            self.assertEqual(main.target(), 'runner.py')  # Older installation.
            store.manager_path().write_text('{"version": 1, "instances": []}')
            self.assertEqual(main.target(), 'nas_manager.py')
            os.environ['NAS_CHILD'] = '1'
            self.assertEqual(main.target(), 'nas_setup.py')
            store.install(CONFIG, 'shadow', IDENTITY, {})
            self.assertEqual(main.target(), 'runner.py')
            store.setup_flag().touch()
            self.assertEqual(main.target(), 'nas_setup.py')

    def test_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            self.assertFalse(healthcheck.healthy(path, 100))
            for status, expected in (('ok', True), ('setup', True), ('error', False)):
                (path / 'health.json').write_text(json.dumps({'status': status, 'updated_at': 90, 'max_age': 120}))
                self.assertEqual(healthcheck.healthy(path, 100), expected)
                self.assertFalse(healthcheck.healthy(path, 500))
