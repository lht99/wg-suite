"""One public listener routes only to registered loopback children."""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import socket
import threading
import unittest
from unittest.mock import patch

import nas_manager as manager
import nas_tabs
import nas_web as web
import sync_relay_frame as wire


class ChildHandler(BaseHTTPRequestHandler):
    release = threading.Event()
    disconnected = threading.Event()

    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != wire.PATH:
            return self.send_error(404)
        data = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == '/api/idle':
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.end_headers()
            self.wfile.write(b'data: ready\n\n')
            self.wfile.flush()
            self.connection.settimeout(3)
            try:
                if not self.connection.recv(1):
                    self.disconnected.set()
            except OSError:
                pass
            return
        if self.path == '/download':
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Disposition', 'attachment; filename="test.bin"')
            self.send_header('Content-Length', '4')
            self.end_headers()
            self.wfile.write(bytes(range(4)))
            return
        if self.path == '/api/events':
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.end_headers()
            self.wfile.write(b'data: first\n\n')
            self.wfile.flush()
            self.release.wait(4)
            try:
                self.wfile.write(b'data: last\n\n')
            except OSError:
                pass
            return
        body = self.path.encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FrontTests(unittest.TestCase):
    def serve(self, handler):
        server = ThreadingHTTPServer((web.LOOPBACK, 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def setUp(self):
        ChildHandler.release.clear()
        ChildHandler.disconnected.clear()
        self.addCleanup(ChildHandler.release.set)
        self.children = {}
        for name in ('wg0', 'wg 1'):
            server = self.serve(ChildHandler)
            self.assertEqual(server.server_address[0], web.LOOPBACK)
            self.children[name] = type('Child', (), {'port': server.server_address[1]})()
        p = patch.object(manager, 'CHILDREN', self.children)
        p.start()
        self.addCleanup(p.stop)
        self.front = self.serve(manager.Handler).server_address[1]

    def request(self, path, headers=None):
        conn = HTTPConnection(web.LOOPBACK, self.front, timeout=3)
        self.addCleanup(conn.close)
        conn.request('GET', path, headers=headers or {})
        return conn.getresponse()

    def test_two_interfaces_and_guide(self):
        for name in self.children:
            response = self.request(web.interface_path(name) + 'console?tab=1')
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b'/console?tab=1')
        response = self.request('/')
        self.assertEqual((response.status, response.getheader('Location')), (303, '/agent/'))
        response = self.request('/guide')
        self.assertEqual(response.status, 200)
        self.assertIn(b'data-api="/agent/api/guide"', response.read())

    def test_rejects_unregistered_and_traversal(self):
        for path in ('/agent/i/unknown/', '/agent/i/wg0/../console',
                     '/agent/i/wg0/%2e%2e/console', '/agent/i/wg0/%2fother',
                     '/agent/i/wg0%2fother/', '/agent/i/wg0/%252e%252e/',
                     '/agent/i/127.0.0.1:1234/'):
            self.assertEqual(self.request(path).status, 404, path)

    def test_prefixed_settings_rejection_is_json(self):
        response = self.request(web.interface_path('wg0') + 'settings/machine/test',
                                {'Host': 'not-allowed.example'})
        self.assertEqual(response.status, 403)
        self.assertIn('application/json', response.getheader('Content-Type'))
        self.assertIn('WEB_HOSTS', response.read().decode())

    def test_events_arrive_before_stream_finishes(self):
        response = self.request('/agent/i/wg0/api/events')
        self.assertEqual(response.getheader('Content-Type'), 'text/event-stream')
        self.assertEqual(response.read1(13), b'data: first\n\n')
        ChildHandler.release.set()
        self.assertIn(b'data: last', response.read())

    def test_download_and_idle_stream_disconnect(self):
        response = self.request('/agent/i/wg0/download')
        self.assertIn('test.bin', response.getheader('Content-Disposition'))
        self.assertEqual(response.read(), bytes(range(4)))
        with socket.create_connection((web.LOOPBACK, self.front), timeout=3) as client:
            client.sendall(b'GET /agent/i/wg0/api/idle HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n')
            data = b''
            while b'data: ready' not in data:
                data += client.recv(4096)
        self.assertTrue(ChildHandler.disconnected.wait(3))

    def test_relay_routes_only_to_a_registered_node(self):
        data = wire.pack(wire.ticket('test-key', 'source', '100.100.100.1', 123), b'opaque')
        with patch.object(manager.store, 'saved_config', return_value={'wg_ip': '100.100.100.1'}):
            conn = HTTPConnection(web.LOOPBACK, self.front, timeout=3)
            try:
                conn.request('POST', wire.PATH, data)
                reply = conn.getresponse()
                self.assertEqual((reply.status, reply.read()), (200, data))
            finally:
                conn.close()
        with patch.object(manager.store, 'saved_config', return_value={'wg_ip': '100.100.100.2'}):
            conn = HTTPConnection(web.LOOPBACK, self.front, timeout=3)
            try:
                conn.request('POST', wire.PATH, data)
                self.assertEqual(conn.getresponse().status, 403)
            finally:
                conn.close()

    def test_child_environment_and_page_paths(self):
        env = manager.child_environment('wg 1', 12345)
        self.assertEqual(env['NAS_WEB_BIND'], web.LOOPBACK)
        self.assertEqual(env['NAS_WEB_PREFIX'], '/agent/i/wg%201')
        with patch.dict(os.environ, NAS_WEB_PREFIX=env['NAS_WEB_PREFIX']):
            html = nas_tabs.render('/?tab=dashboard', siblings=(
                ('manager', '/agent/', False), ('wg 1', web.interface_path('wg 1'), True))).decode()
            self.assertIn('/agent/i/wg%201/console', html)
            self.assertIn('href="/agent/i/wg%201/?tab=', html)
            self.assertIn('href="/agent/"', html)

    def test_restart_waits_for_post_response(self):
        stopped, started = threading.Event(), threading.Event()
        child = type('Child', (), {'stop': lambda self: stopped.set()})()
        with patch.object(manager, 'CHILDREN', {'wg0': child}), \
                patch.object(manager, 'start', lambda *args: started.set()):
            with manager.REQUESTS:
                manager.POSTS_IN_FLIGHT['wg0'] = 1
            try:
                manager.restart_after_posts('wg0', child)
                self.assertFalse(stopped.wait(0.1))
            finally:
                with manager.REQUESTS:
                    manager.POSTS_IN_FLIGHT.pop('wg0', None)
                    manager.REQUESTS.notify_all()
            self.assertTrue(started.wait(3))
            self.assertTrue(stopped.is_set())
