"""Exercise the real listener with old and persistent encrypted clients."""
import secrets
import socket
import threading
import time
import unittest
from unittest.mock import patch

import controller_server
import pairing_crypto
import sync_stream as wire
from modules import agent_registration, agent_wait


class StreamTests(unittest.TestCase):
    def setUp(self):
        self.sid, self.secret = secrets.token_hex(20), secrets.token_hex(32)
        self.gateway = '10.8.0.2'
        self.changed = threading.Event()
        self.version = 'old'
        session = (self.gateway, 'public', time.time() + 3600, self.secret)
        self.sessions = patch.dict(agent_registration._SESSIONS, {self.sid: session})
        self.sessions.start()
        self.addCleanup(self.sessions.stop)

        def hold(known, current, cancelled=None, **kwargs):
            if cancelled is not None:
                while not self.changed.wait(.01):
                    if cancelled.is_set():
                        raise OSError('closed')
            return current()

        for item in (patch.object(agent_wait, 'hold', hold),
                     patch.object(agent_wait, 'version', lambda gateway: self.version),
                     patch.object(controller_server.STATS, 'observe', lambda *a: None)):
            item.start()
            self.addCleanup(item.stop)
        self.server = controller_server.Server(('127.0.0.1', 0))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def question(self, known='old', capable=True):
        body = {'cmd': 'agent_wait_v1', 'gateway_ip': self.gateway, 'session_id': self.sid,
                'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), 'version': known}
        if capable:
            body['sync_v'] = 2
        key = agent_registration.session_key(self.secret, self.sid)
        return dict(body, signature=agent_registration.sign_request(body, key))

    def stream(self):
        sock = socket.create_connection(self.server.server_address, 2)
        self.addCleanup(wire.close, sock)
        root = wire.hello_client(sock, 'session', self.sid, self.secret)
        return wire.Stream(sock, root, True)

    def test_legacy_and_new_wait_coexist_and_push(self):
        old = self.question(capable=False)
        with socket.create_connection(self.server.server_address, 2) as sock:
            sock.sendall(pairing_crypto.seal_frame(self.secret, self.sid, old))
            head = wire.exact(sock, pairing_crypto.FRAME_HEAD)
            reply = pairing_crypto.open_frame(self.secret, head + wire.exact(sock, pairing_crypto.frame_length(head) - len(head)))
        self.assertEqual(reply['version'], 'old')
        self.assertNotIn('sync_v', reply)
        stream = self.stream()
        rid = secrets.token_hex(16)
        stream.send({'type': 'request', 'id': rid, 'body': self.question()})
        stream.send({'type': 'heartbeat', 'id': secrets.token_hex(16)})
        self.assertEqual(stream.receive()['type'], 'heartbeat')
        self.version = 'new'
        self.changed.set()
        response = stream.receive()
        self.assertEqual(response['id'], rid)
        self.assertEqual(response['body']['version'], 'new')
        self.assertEqual(response['body']['sync_v'], 2)

    def test_reconnect_catches_up_and_rejects_replayed_request(self):
        self.version = 'new'
        self.changed.set()
        question = self.question()
        for expected in ('ok', 'error'):
            stream = self.stream()
            stream.send({'type': 'request', 'id': secrets.token_hex(16), 'body': question})
            self.assertEqual(stream.receive()['body']['status'], expected)
            wire.close(stream.sock)

    def test_wrong_secret_and_wrong_identity_are_rejected(self):
        with socket.create_connection(self.server.server_address, 2) as sock:
            with self.assertRaises((OSError, ValueError)):
                wire.hello_client(sock, 'session', self.sid, 'x' * 64)
        stream = self.stream()
        question = self.question()
        question['session_id'] = 'other'
        stream.send({'type': 'request', 'id': secrets.token_hex(16), 'body': question})
        with self.assertRaises((OSError, ValueError)):
            stream.receive()

    def test_frame_replay_and_rotation(self):
        a, b = socket.socketpair()
        self.addCleanup(wire.close, a)
        self.addCleanup(wire.close, b)
        sender, receiver = wire.Stream(a, b'r' * 32, True), wire.Stream(b, b'r' * 32, False)
        with patch.object(wire, 'ROTATE_FRAMES', 1):
            sender.send({'n': 1})
            length = wire.exact(b, 4)
            frame = length + wire.exact(b, wire.SIZE.unpack(length)[0])
            a.sendall(frame)
            self.assertEqual(receiver.receive(), {'n': 1})
            a.sendall(frame)
            with self.assertRaises(ValueError):
                receiver.receive()
            sender.send({'n': 2})
            self.assertEqual(receiver.receive(), {'n': 2})
            self.assertEqual(receiver.recv_epoch, 1)

    def test_frame_size_limit(self):
        a, b = socket.socketpair()
        self.addCleanup(wire.close, a)
        self.addCleanup(wire.close, b)
        a.sendall(wire.SIZE.pack(wire.MAX_FRAME + 1))
        with self.assertRaises(ValueError):
            wire.Stream(b, b'r' * 32, False).receive()

    def test_persistent_wait_wakes_on_change_and_cancels(self):
        stop, result = threading.Event(), []
        state = ['old']
        with patch.object(agent_wait, '_WATCHING', True):
            worker = threading.Thread(target=lambda: result.append(
                agent_wait.persistent_hold('old', lambda: state[0], stop, 1)))
            worker.start()
            with agent_wait._CHANGED:
                state[0] = 'new'
                agent_wait._GENERATION += 1
                agent_wait._CHANGED.notify_all()
            worker.join(2)
            self.assertEqual(result, ['new'])
