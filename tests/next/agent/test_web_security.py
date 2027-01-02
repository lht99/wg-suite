"""Shared sessions, proxy boundaries and opt-in legacy routing."""
from email.message import Message
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookiejar import CookieJar
import json
import os
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.request import Request, build_opener, HTTPCookieProcessor

import nas_manager as manager
import nas_web as web
import store
import sync_relay_frame as wire


class SessionChild(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        expected = web.shared_login(self.headers, manager.SESSION, 'Session private')
        ok = self.headers.get('Authorization', '') == expected
        self.send_response(200 if ok else 401)
        self.end_headers()
        self.wfile.write(b'ok' if ok else b'no')

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)


class WebSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.auth = store.hash_login('admin', 'test-password-123')

    def serve(self, handler):
        server = ThreadingHTTPServer((web.LOOPBACK, 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for p in (patch.object(store, 'manager', return_value={'version': 1, 'auth': self.auth, 'instances': []}),
                  patch.dict(os.environ, {'NAS_WEB_PREFIX': '/agent/i/wg0', 'NAS_SESSION': manager.SESSION,
                                         'NAS_WEB_HOSTS': 'admin.example.test',
                                         'NAS_WEB_TRUSTED_PROXIES': '127.0.0.1/32',
                                         'NAS_WEB_LEGACY_PORTS': '0'})):
            p.start()
            self.addCleanup(p.stop)
        children = {name: type('Child', (), {'port': self.serve(SessionChild).server_port})()
                    for name in ('wg0', 'wg1')}
        p = patch.object(manager, 'CHILDREN', children)
        p.start()
        self.addCleanup(p.stop)
        self.front = self.serve(manager.Handler).server_port

    def request(self, method, path, headers=None, body=None, port=None):
        conn = HTTPConnection(web.LOOPBACK, port or self.front, timeout=5)
        try:
            conn.request(method, path, body, headers or {})
            response = conn.getresponse()
            return response.status, response.headers, response.read()
        finally:
            conn.close()

    def test_one_login_two_interfaces_and_private_guide(self):
        jar = CookieJar()
        opener = build_opener(HTTPCookieProcessor(jar))
        base = 'http://127.0.0.1:%d' % self.front
        req = Request(base + '/agent/api/login', data=json.dumps(
            {'username': 'admin', 'password': 'test-password-123'}).encode(),
            headers={'X-Setup': '1', 'Content-Type': 'application/json'})
        with opener.open(req, timeout=5) as response:
            cookie = response.headers.get('Set-Cookie')
            self.assertIn('Path=/agent', cookie)
            self.assertIn('HttpOnly', cookie)
            self.assertIn('SameSite=Strict', cookie)
        for path in ('/agent/i/wg0/', '/agent/i/wg1/', '/agent/api/guide'):
            with opener.open(base + path, timeout=5) as response:
                self.assertEqual(response.status, 200)
        with opener.open(base + '/guide', timeout=5) as response:
            self.assertIn(b'id="interfaces"', response.read())
        with opener.open(base + '/agent/api/guide', timeout=5) as response:
            interfaces = json.load(response)['web']['interfaces']
        self.assertEqual(interfaces, [
            {'name': 'wg0', 'path': '/agent/i/wg0/'},
            {'name': 'wg1', 'path': '/agent/i/wg1/'},
        ])
        for item in interfaces:
            with opener.open(base + item['path'], timeout=5) as response:
                self.assertEqual(response.geturl(), base + item['path'])
        for path in ('/guide', '/api/sync-relay-v1', '/other'):
            req = Request(base + path)
            jar.add_cookie_header(req)
            self.assertIsNone(req.get_header('Cookie'), path)
        status, _, _ = self.request('GET', '/agent/i/wg0/', {'Authorization': 'Basic forged'})
        self.assertEqual(status, 401)

    def test_origin_csrf_host_and_trusted_https(self):
        base = {'Host': 'admin.example.test', 'X-Setup': '1', 'X-Forwarded-Proto': 'https'}
        body = json.dumps({'username': 'admin', 'password': 'test-password-123'})
        status, headers, _ = self.request('POST', '/agent/api/login',
                                          dict(base, Origin='https://admin.example.test'), body)
        self.assertEqual(status, 200)
        self.assertIn('; Secure', headers.get('Set-Cookie'))
        for path in ('/agent/api/login', '/agent/i/wg0/console/action'):
            status, _, _ = self.request('POST', path, dict(base, Origin='https://evil.example.test'), body)
            self.assertEqual(status, 403)
        status, _, _ = self.request('POST', '/agent/api/login', {'Host': '127.0.0.1'}, body)
        self.assertEqual(status, 403)
        status, _, _ = self.request('GET', '/agent/', {'Host': 'evil.example.test'})
        self.assertEqual(status, 403)

    def test_untrusted_forwarded_proto_is_ignored(self):
        headers = Message()
        headers['Host'] = 'admin.example.test'
        headers['Origin'] = 'https://admin.example.test'
        headers['X-Forwarded-Proto'] = 'https'
        handler = type('Request', (), {'connection': None, 'client_address': ('192.0.2.2', 123), 'headers': headers})()
        self.assertEqual(web.scheme(handler), 'http')
        self.assertFalse(web.origin_allowed(handler))

    def test_untrusted_origin_api_is_json_with_proxy_guidance(self):
        body = json.dumps({'username': 'admin', 'password': 'test-password-123'})
        status, headers, raw = self.request(
            'POST', '/agent/api/login',
            {'Host': 'admin.example.test', 'Origin': 'https://admin.example.test',
             'X-Forwarded-Proto': 'https', 'X-Setup': '1'}, body,
            port=self.front)
        self.assertEqual(status, 200)  # loopback is trusted in this harness
        self.assertIn('; Secure', headers.get('Set-Cookie'))
        with patch.dict(os.environ, {'NAS_WEB_TRUSTED_PROXIES': '192.0.2.2/32'}):
            status, headers, raw = self.request(
                'POST', '/agent/api/login',
                {'Host': 'admin.example.test', 'Origin': 'https://admin.example.test',
                 'X-Forwarded-Proto': 'https', 'X-Setup': '1'}, body,
                port=self.front)
        self.assertEqual(status, 403)
        self.assertIn('WEB_TRUSTED_PROXIES', json.loads(raw)['error'])

    def test_missing_interface_api_is_json(self):
        status, headers, raw = self.request('GET', '/agent/i/missing/api/v1/flow')
        self.assertEqual(status, 404)
        self.assertEqual(headers.get_content_type(), 'application/json')
        self.assertIn('interface', json.loads(raw)['error'].lower())

    def test_legacy_opt_in_and_opaque_relay(self):
        manager.legacy_start('wg0', 12345)
        self.assertFalse(manager.LEGACY)
        # Legacy listeners are available only during the 145 transition.
        with patch.dict(os.environ, {'NAS_WEB_LEGACY_PORTS': '1'}), \
                patch.object(manager.version, 'VERSION', 'beta145.2'):
            manager.legacy_start('wg0', self.free_port())
            self.addCleanup(manager.legacy_stop, 'wg0')
            port = manager.LEGACY['wg0'].server_port
            status, headers, _ = self.request('GET', '/console?tab=1', port=port)
            self.assertEqual((status, headers.get('Location')), (303, '/agent/i/wg0/console?tab=1'))
            self.assertEqual(self.request('POST', '/console/action', body=b'x', port=port)[0], 410)
            data = wire.pack(wire.ticket('test-key', 'source', '100.100.100.1', 123), b'opaque')
            with patch.object(store, 'saved_config', return_value={'wg_ip': '100.100.100.1'}):
                self.assertEqual(self.request('POST', wire.PATH, body=data, port=port)[0::2], (200, data))
                self.assertEqual(self.request('POST', wire.PATH, body=data)[0::2], (200, data))

    def test_new_interfaces_do_not_open_legacy_ports(self):
        from pathlib import Path
        with patch.dict(os.environ, {'NAS_WEB_LEGACY_PORTS': '1'}), \
                patch.object(store, 'ROOT', Path(self.tmp.name)), \
                patch.object(manager, 'Child'), patch.object(manager, 'legacy_start') as legacy:
            manager.start('new', 12345)
            legacy.assert_not_called()

    def test_legacy_listener_expires_after_transition_release(self):
        with patch.dict(os.environ, {'NAS_WEB_LEGACY_PORTS': '1'}), \
                patch.object(manager.version, 'VERSION', '146'):
            manager.legacy_start('wg0', self.free_port())
            self.assertFalse(manager.LEGACY)

    @staticmethod
    def free_port():
        import socket
        with socket.socket() as sock:
            sock.bind((web.LOOPBACK, 0))
            return sock.getsockname()[1]
