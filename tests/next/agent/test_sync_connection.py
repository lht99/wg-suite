"""Check stream reuse, concurrent replies and reconnect after a broken socket."""
import secrets
import socket
import socketserver
import threading
import time
import unittest
from unittest.mock import patch

import sync_stream as wire
from modules import sync_connection as connection


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        self.secret = secrets.token_hex(32)
        self.accepted = []
        owner = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                owner.accepted.append(self.request)
                try:
                    if wire.exact(self.request, len(wire.MAGIC)) != wire.MAGIC:
                        return
                    root, _, _ = wire.hello_server(self.request, lambda kind, ident: owner.secret)
                    stream = wire.Stream(self.request, root, False)
                    while True:
                        msg = stream.receive()
                        if msg['type'] == 'heartbeat':
                            stream.send({'type': 'heartbeat', 'id': msg['id']})
                        else:
                            stream.send({'type': 'response', 'id': msg['id'], 'body': {'status': 'ok', 'n': msg['body']['n']}})
                except (OSError, ValueError):
                    pass

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True

        self.server = Server(('127.0.0.1', 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(connection.close_all)

    def call(self, n):
        return connection.call('session', 'sid', self.secret, [('vps', '127.0.0.1')],
                               self.server.server_address[1], {'cmd': 'test', 'n': n}, 3)[0]['n']

    def test_concurrent_requests_share_one_connection(self):
        results = []
        threads = [threading.Thread(target=lambda i=i: results.append(self.call(i))) for i in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        self.assertEqual(sorted(results), list(range(6)))
        self.assertEqual(len(self.accepted), 1)

    def test_reconnect_after_close_and_backoff_on_failure(self):
        self.assertEqual(self.call(1), 1)
        connection.close_all()
        self.assertEqual(self.call(2), 2)
        self.assertEqual(len(self.accepted), 2)
        connection.close_all()
        with patch('socket.create_connection', side_effect=OSError) as connect:
            for _ in range(2):
                with self.assertRaises(OSError):
                    connection.call('session', 'sid', self.secret, [('vps', 'bad')], 1,
                                    {'cmd': 'test'}, 3, connect=connect)
            self.assertEqual(connect.call_count, 1)

    def test_missing_heartbeat_closes_half_open_connection(self):
        a, b = socket.socketpair()
        self.addCleanup(wire.close, b)
        with patch.object(wire, 'HEARTBEAT', .03), patch.object(wire, 'DEAD_AFTER', .12):
            channel = connection.Channel(a, b'r' * 32, 'vps', 1)
            self.addCleanup(channel.close)
            self.assertTrue(channel.stopped.wait(2))
            self.assertTrue(channel.closed)

    def test_fifty_failed_reconnects_are_spread_and_not_retried_immediately(self):
        with patch('modules.sync_connection.random.uniform', side_effect=[1 + i / 50 for i in range(50)]):
            with patch('modules.sync_connection.socket.create_connection', side_effect=OSError) as connect:
                for i in range(50):
                    for _ in range(2):
                        with self.assertRaises(OSError):
                            connection.call('session', 'agent-%d' % i, self.secret, [('vps', 'local')], 1,
                                            {'cmd': 'test'}, 3, connect=connect)
                self.assertEqual(connect.call_count, 50)
        deadlines = [after for _, after in connection._RETRY.values() if after > time.monotonic()]
        self.assertEqual(len(deadlines), 50)
        self.assertGreater(max(deadlines) - min(deadlines), .8)
