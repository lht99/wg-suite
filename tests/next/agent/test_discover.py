import json
import socketserver
import threading
import time
import unittest
from unittest.mock import patch

import nas_discover as discover

NET = '100.100.100.0/24'


def peer(allowed, handshake=0, key='K'):
    return {'public_key': key, 'allowed_ips': allowed, 'handshake': handshake}


class Answer(socketserver.StreamRequestHandler):
    reply = {'status': 'error', 'message': 'unsupported command'}

    def handle(self):
        self.rfile.readline()
        self.wfile.write((json.dumps(self.reply) + '\n').encode())


class DiscoverTests(unittest.TestCase):
    def serve(self, handler):
        server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def test_tunnel_states(self):
        now = int(time.time())
        cases = (([peer('100.100.100.5/32', now)], 'missing'), ([peer('100.100.100.1/32')], 'down'),
                 ([peer('100.100.100.0/24', now - 900)], 'old'), ([peer('0.0.0.0/0,::/0', now - 5)], 'ok'))
        for peers, state in cases:
            with patch.object(discover.READER, 'peers', return_value={'peers': peers}):
                self.assertEqual(discover.tunnel('wg5', '100.100.100.100', NET)[0]['state'], state)

    def test_only_addresses_inside_the_tunnel_are_asked(self):
        now = time.time()
        peers = [peer('100.100.100.7/32,192.168.1.0/24', now), peer('100.100.100.8/32', now - 9999), peer('8.8.8.8/32', now)]
        self.assertEqual(discover.candidates('100.100.100.100', NET, peers, '10.0.0.9'), ['10.0.0.9', '100.100.100.1', '100.100.100.7'])
        self.assertNotIn('100.100.100.1', discover.candidates('100.100.100.1', NET, []))

    def test_only_a_controller_is_recognised(self):
        self.assertTrue(discover.is_controller('127.0.0.1', self.serve(Answer)))
        self.assertFalse(discover.is_controller('127.0.0.1', self.serve(type('Other', (Answer,), {'reply': {'status': 'ok'}}))))
        self.assertFalse(discover.is_controller('127.0.0.1', self.serve(type('Text', (Answer,), {'reply': 'hello'}))))
        self.assertFalse(discover.is_controller('127.0.0.1', 1))

    def test_find(self):
        port = self.serve(Answer)
        with patch.object(discover.READER, 'peers', return_value={'peers': []}):
            with patch.object(discover, 'candidates', return_value=['127.0.0.1']):
                self.assertEqual(discover.find('wg5', '100.100.100.100', NET, ports=(1, port)), {
                    'tunnel': {'state': 'missing', 'text': unittest.mock.ANY}, 'controller': '127.0.0.1', 'port': port})
                self.assertEqual(discover.find('wg5', '100.100.100.100', NET, ports=(1,))['controller'], '')
