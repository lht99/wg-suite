import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import nas_pair
import nas_switch
import pairing_crypto as crypto
import store

SECRET = 's' * 44
IDENTITY = {'version': 1, 'interface': 'wg5', 'wg_ip': '100.100.100.100', 'public_key': 'K'}


class FakeController:
    """Follows the enrollment protocol; `approve` decides the answer."""
    def __init__(self, approve='approved', tamper=False):
        self.approve, self.tamper = approve, tamper

    def __call__(self, req, host, port):
        if req['cmd'] == 'agent_enroll_start':
            self.request, self.nonce = req, b'n' * 32
            self.private, self.public = crypto.new_key()
            return {'status': 'ok', 'id': 'x', 'controller_key': self.public.hex(), 'nonce': self.nonce.hex()}
        if req['cmd'] == 'agent_enroll_reveal':
            self.agent, nonce = bytes.fromhex(req['agent_key']), bytes.fromhex(req['nonce'])
            assert crypto.commitment(self.agent, nonce) == self.request['commit']
            self.digest = crypto.transcript(self.request['wg_ip'], self.request['public_key'], self.agent, nonce,
                                            self.public, self.nonce)
            self.code = crypto.code(self.digest)
            return {'status': 'ok'}
        sealed = crypto.seal(self.private, self.agent, self.digest, SECRET.encode())
        return {'status': 'ok', 'state': self.approve, 'sealed': '00' + sealed[2:] + '0' if self.tamper else sealed}


def finish(read, *states):
    for _ in range(200):
        if read() in states:
            return read()
        time.sleep(0.02)
    raise AssertionError(read())


class CryptoTests(unittest.TestCase):
    def test_same_result_as_openssl(self):
        for private, public in (
                ('77076d0a7318a57d3c16c17251b26645df4c2f92ebc0992ac177fba51db92c2a',
                 'f8a9535a2d2ff605e8e144d54f4ef5c62313a2055dbb21fddd3fd9c299eb015d'),
                ('01' * 32, 'a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209')):
            self.assertEqual(crypto.x25519(bytes.fromhex(private)).hex(), public)

    def test_both_sides_agree(self):
        (a, pub_a), (b, pub_b) = crypto.new_key(), crypto.new_key()
        self.assertEqual(crypto.x25519(a, pub_b), crypto.x25519(b, pub_a))

    def test_sync_envelope_round_trip_and_tamper(self):
        secret, sid, obj = 's' * 40, 'a' * 40, {'cmd': 'agent_export_v3', 'peers': [1, 2, 3], 'vi': 'cổng'}
        envelope = crypto.sync_seal(secret, sid, obj)
        self.assertEqual((envelope['enc'], envelope['sid']), (1, sid))
        self.assertNotIn(b'agent_export', envelope['c'].encode())  # The command is not in the clear.
        self.assertEqual(crypto.sync_open(secret, sid, envelope), obj)
        self.assertEqual(crypto.sync_seal(secret, sid, obj)['n'] != envelope['n'], True)  # Fresh nonce each time.
        with self.assertRaises(ValueError):  # Changed ciphertext is rejected.
            changed = ('1' if envelope['c'][0] == '0' else '0') + envelope['c'][1:]
            crypto.sync_open(secret, sid, dict(envelope, c=changed))
        with self.assertRaises(ValueError):  # Wrong secret is rejected.
            crypto.sync_open('x' * 40, sid, envelope)


@patch.object(nas_pair, 'POLL_SECONDS', 0.01)
class PairTests(unittest.TestCase):
    def pair(self, controller):
        got = []
        pairing = nas_pair.Pairing('10.0.0.9', 9000, IDENTITY, got.append, controller)
        pairing.start()
        return pairing, got

    def test_approved_agent_receives_the_key_and_same_code(self):
        controller = FakeController()
        pairing, got = self.pair(controller)
        self.assertEqual(pairing.code, controller.code)
        finish(lambda: bool(got), True)
        self.assertEqual(got, [SECRET])
        self.assertNotIn(SECRET, json.dumps(pairing.view()))

    def test_rejected_or_changed_answer_gives_no_key(self):
        for controller in (FakeController('rejected'), FakeController(tamper=True)):
            pairing, got = self.pair(controller)
            finish(lambda: pairing.state, 'failed')
            self.assertEqual(got, [])

    def test_older_controller_is_explained(self):
        with self.assertRaisesRegex(ValueError, 'chưa hỗ trợ'):
            self.pair(lambda *a: {'status': 'error', 'message': 'unknown command'})
        with self.assertRaisesRegex(ValueError, 'Không tới được'):
            self.pair(lambda *a: {'status': 'error', 'message': '[Errno 111] Connection refused'})


class SwitchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for item in (patch.object(store, 'STATE', Path(self.tmp.name)), patch.object(nas_pair, 'POLL_SECONDS', 0.01)):
            item.start()
            self.addCleanup(item.stop)
        self.config = {'controller': '10.0.0.1', 'port': 9000, 'registration': {'key': 'old' * 12, 'role': 'gateway'}}
        self.peer = {'a': {'wg_ip': '100.100.100.5', 'allowed_ips': '100.100.100.5/32'}}
        store.install(self.config, 'active', IDENTITY, self.peer, managed={'a'}, history={'a': {'last_handshake': 1}})
        self.applied = []

    def switch(self, result):
        def apply(config, desired):
            store.install(config, 'active', IDENTITY, desired)
            self.applied.append(config)
        return nas_switch.Switch(lambda: {'a'}, apply, lambda config: result,
                                 lambda *a: nas_pair.Pairing(*a, request=FakeController()))

    def test_switches_after_approval_and_can_return(self):
        switch = self.switch({'steps': [], 'desired': self.peer})
        switch.request({'controller': '10.0.0.2', 'port': '9001'})
        finish(lambda: len(self.applied), 1)
        config = store.setting('config')
        self.assertEqual((config['controller'], config['port'], config['registration']['key']), ('10.0.0.2', 9001, SECRET))
        self.assertEqual(store.setting('previous'), self.config)
        self.assertEqual(store.load_managed_keys(), {'a'})
        self.assertEqual(store.load_endpoint_history(), {})
        self.assertNotIn(SECRET, json.dumps(switch.view()))
        switch.revert()
        finish(lambda: len(self.applied), 2)
        self.assertEqual(store.setting('config'), self.config)

    def test_asks_before_peers_would_be_removed(self):
        switch = self.switch({'steps': [], 'desired': {}})
        switch.request({'controller': '10.0.0.2', 'port': '9000'})
        finish(lambda: switch.view()['state'], 'confirm')
        self.assertEqual(switch.view()['losing'], ['100.100.100.5'])
        self.assertEqual(self.applied, [])
        switch.commit()
        self.assertEqual(len(self.applied), 1)

    def test_failed_test_keeps_the_old_controller(self):
        switch = self.switch({'steps': [{'detail': 'Không tới được'}], 'desired': None})
        switch.request({'controller': '10.0.0.2', 'port': '9000'})
        finish(lambda: switch.view()['state'], 'failed')
        self.assertIn('Không tới được', switch.view()['message'])
        self.assertEqual(store.setting('config'), self.config)
