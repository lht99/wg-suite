"""The sync transport encrypts a session request and decrypts the answer, and stays plaintext when off."""
import json
import unittest

import pairing_crypto
from modules import controller as tcp


class FakeConn:
    def __init__(self, sent, reply):
        self.sent, self._reply = sent, reply

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, _):
        pass

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, _):
        data, self._reply = self._reply, b''
        return data


class SyncEncTests(unittest.TestCase):
    def tearDown(self):
        tcp.ENC.clear()

    def test_on_encrypts_request_and_decrypts_response(self):
        secret, sid, sent = 's' * 40, 'a' * 40, []
        tcp.ENC.clear()
        tcp.ENC.update(id=sid, secret=secret, on=True)
        reply = (json.dumps(pairing_crypto.sync_seal(secret, sid, {'status': 'ok', 'peers': ['map']})) + '\n').encode()
        resp = tcp.request_controller({'cmd': 'agent_export_v3', 'session_id': sid, 'gateway_ip': '10.8.0.1'},
                                      'h', 1, connect=lambda addr, timeout=10: FakeConn(sent, reply))
        self.assertEqual(resp, {'status': 'ok', 'peers': ['map']})
        wire = json.loads(sent[0].decode())
        self.assertEqual(wire['enc'], 1)
        self.assertNotIn('agent_export', sent[0].decode())  # Command not in the clear.
        self.assertEqual(pairing_crypto.sync_open(secret, sid, wire)['cmd'], 'agent_export_v3')  # Server can read it.

    def test_off_sends_plaintext(self):
        sent = []
        resp = tcp.request_controller({'cmd': 'agent_export_v3', 'session_id': 'a' * 40, 'gateway_ip': 'y'},
                                      'h', 1, connect=lambda addr, timeout=10: FakeConn(sent, b'{"status":"ok"}\n'))
        self.assertEqual(resp, {'status': 'ok'})
        self.assertIn('"cmd"', sent[0].decode())  # Plaintext when encryption was not negotiated.

    def test_wrong_session_id_is_not_encrypted(self):
        sent = []
        tcp.ENC.clear()
        tcp.ENC.update(id='a' * 40, secret='s' * 40, on=True)
        tcp.request_controller({'cmd': 'agent_register_v2'},  # No session_id: register is never encrypted.
                               'h', 1, connect=lambda addr, timeout=10: FakeConn(sent, b'{"status":"ok"}\n'))
        self.assertIn('agent_register_v2', sent[0].decode())


if __name__ == '__main__':
    unittest.main()
