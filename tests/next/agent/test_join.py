import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import nas_join
import nas_pair
import pairing_crypto as crypto
import store
from test_pair import FakeController, finish

KEY = 'A' * 43 + '='
GOOD = {'key': 's' * 44, 'tunnel': {'address': '10.8.0.5/24', 'vps_ip': '10.8.0.1', 'port': 9001, 'public_key': KEY, 'endpoint': 'vpn.example:51820'}}


class Controller(FakeController):
    def __init__(self, answer):
        super().__init__()
        self.answer = answer

    def __call__(self, req, host, port):
        if req['cmd'] == 'agent_enroll_status':
            return {'status': 'ok', 'state': 'approved', 'sealed': crypto.seal(self.private, self.agent, self.digest, json.dumps(self.answer).encode())}
        return super().__call__(req, host, port)


@patch.object(nas_pair, 'POLL_SECONDS', 0.01)
class JoinTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.made = Path(folder.name), []
        for item in (patch.object(store, 'ROOT', self.root), patch('builtins.print'), patch.object(nas_join.wg_tunnel, 'create', self.create)):
            item.start()
            self.addCleanup(item.stop)

    def create(self, folder, address, private='', listen_port=0, peers=(), forward=False):
        self.assertEqual(listen_port, 51999)
        self.assertTrue(forward)
        self.made.append((address, private, peers))
        return 'wgs0'

    def ask(self, answer):
        controller = Controller(answer)
        join = nas_join.Join('1.2.3.4', 9001, lambda name: 44351, listen_port=51999, keepalive=30, request=controller)
        join.start()
        return join, controller

    def test_approved(self):
        (self.root / 'wgs0').mkdir()
        (self.root / 'wgs0/agent.db').write_text('old')
        join, controller = self.ask(GOOD)
        finish(lambda: 'page' in join.view(), True)
        self.assertEqual((controller.request['wg_ip'], controller.request['want_peer']), ('', True))
        (address, private, peers), = self.made
        self.assertEqual(nas_join.wg_tunnel.public_key(private), controller.request['public_key'])
        self.assertEqual((address, peers), ('10.8.0.5/24', [{'public_key': KEY, 'endpoint': 'vpn.example:51820', 'allowed_ips': '10.8.0.1/32'}]))
        draft = json.loads((self.root / 'wgs0/draft.json').read_text())
        self.assertEqual([p.name for p in (self.root / 'wgs0').iterdir()], ['draft.json'])
        self.assertEqual(len(list(self.root.glob('wgs0.old-*/agent.db'))), 1)
        self.assertEqual(draft['persistent_keepalive'], 30)
        self.assertEqual((draft['controller'], draft['port'], draft['wg_ip']), ('10.8.0.1', 9001, '10.8.0.5'))
        self.assertNotIn('s' * 44, json.dumps(join.view()))
        self.assertNotIn(private, json.dumps(join.view()) + json.dumps(controller.request))

    def test_bad_answers_make_nothing(self):
        for change in ({'address': '10.8.0.5/8'}, {'vps_ip': '10.9.0.1'}, {'vps_ip': '10.8.0.5'}, {'public_key': 'x'},
                       {'endpoint': 'a b:1'}, {'endpoint': '-x:1'}, {'port': 0}, {'port': '9001'}):
            join, _ = self.ask(dict(GOOD, tunnel=dict(GOOD['tunnel'], **change)))
            finish(lambda: join.view()['state'], 'failed')
        self.assertEqual(self.made, [])

    def test_older_controller_is_explained(self):
        join = nas_join.Join('1.2.3.4', 9001, None, request=lambda *a: {'status': 'error', 'message': 'Expected 4 octets'})
        with self.assertRaisesRegex(ValueError, 'chưa hỗ trợ'):
            join.start()
