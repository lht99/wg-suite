"""Drive the installer over HTTP with a fake WireGuard and a fake Controller."""
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

import nas_setup as setup
import nas_install
import store

KEY = 'A' * 43 + '='
SECRET = 'k' * 40
FORM = {'port': 0, 'controller': '127.0.0.1', 'key': SECRET, 'selection': 'wg5|100.100.100.100',
        'role': 'gateway', 'sync_interval': '5', 'persistent_keepalive': '25'}


class Controller(socketserver.StreamRequestHandler):
    session_secret = None  # 128: the forward-secret session secret from agent_register_v3, shared across requests.

    def handle(self):
        import gateway_agent as agent
        import pairing_crypto
        line = self.rfile.readline()
        if not line:
            return
        outer = json.loads(line)
        sid = outer.get('sid')
        # From 126 the request is encrypted: register is keyed by the public key with the long-term secret; a later
        # session request is keyed by the session id with the forward-secret secret derived at registration (128).
        register = sid == KEY
        transport = SECRET if register else (Controller.session_secret or SECRET)
        try:
            request = pairing_crypto.sync_open(transport, sid, outer)
        except (ValueError, KeyError, TypeError):
            self.wfile.write(b'{"status":"error","message":"cannot decrypt; upgrade agent to 126"}\n')
            return
        signature = request.pop('signature', None)
        good = agent.signed_request(dict(request), SECRET)['signature'] == signature
        if request['cmd'] in ('agent_register_v2', 'agent_register_v3'):
            token = 's' * 40
            if not good:
                answer = {'status': 'error', 'message': 'invalid registration signature'}
            else:
                answer = {'status': 'ok', 'session_id': token, 'session_expires': int(time.time()) + 3600}
                if request['cmd'] == 'agent_register_v3':  # 128 forward secrecy: echo an ephemeral and derive the secret.
                    agent_eph = bytes.fromhex(request['eph'])
                    priv, pub = pairing_crypto.new_key()
                    Controller.session_secret = pairing_crypto.session_dh(
                        priv, agent_eph, agent_eph, pub, token, request['public_key'])
                    answer['eph'] = pub.hex()
                else:
                    Controller.session_secret = SECRET
            reply_secret = SECRET  # The registration reply is sealed with the long-term key, like the real Controller.
        else:
            answer = {'status': 'ok', 'gateway': '100.100.100.100', 'export_complete': True,
                      'peers': [{'wg_ip': '100.100.100.5', 'public_key': 'B' * 42 + 'A=',
                                 'allowed_ips': '100.100.100.5/32,10.9.0.0/24'}]}
            envelope = agent.signed_request({
                'protocol': 'ops4-agent-export-response-v3', 'request_nonce': request['nonce'],
                'request_timestamp': request['timestamp'], 'response': dict(answer)}, agent.SESSION['key'])
            answer['response_auth'] = {'version': 3, 'request_nonce': request['nonce'],
                                       'request_timestamp': request['timestamp'], 'mac': envelope['signature']}
            reply_secret = Controller.session_secret or SECRET
        self.wfile.write((json.dumps(pairing_crypto.sync_seal(reply_secret, sid, answer)) + '\n').encode())


class SetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.saved_agent = sys.modules.pop('gateway_agent', None)
        self.addCleanup(lambda: (sys.modules.pop('gateway_agent', None),
                                 self.saved_agent and sys.modules.update(gateway_agent=self.saved_agent)))
        self.restarts = []
        patches = [patch.object(store, 'STATE', self.state), patch.object(store, 'ROOT', self.state),
                   patch.dict('os.environ', NAS_SESSION='session'), patch.object(store, 'CANDIDATE', None),
                   patch.object(setup, 'TESTED', None), patch.object(setup, 'LOGIN', None),
                   patch.object(setup, 'IMPORT', self.state / 'config.json'),
                   patch.object(setup, 'restart_soon', lambda: self.restarts.append(1)),
                   patch.object(setup.READER, 'interfaces', return_value=['wg5', 'wg9']),
                   patch.object(nas_install, 'inspect_interface', side_effect=lambda n: (KEY, ['100.100.100.100'])),
                   patch('subprocess.run', side_effect=self.command), patch('builtins.print')]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        setup.DRAFT.clear()
        Controller.session_secret = None
        store.manager_path().write_text(json.dumps({'version': 1, 'instances': [],
                                                    'auth': store.hash_login('admin', 'matkhau-123')}))
        setup.prepare()
        self.controller = self.serve(socketserver.ThreadingTCPServer(('127.0.0.1', 0), Controller))
        self.web = self.serve(ThreadingHTTPServer(('127.0.0.1', 0), setup.Handler))
        self.form = dict(FORM, port=str(self.controller))
        self.cookie = ''

    def serve(self, server):
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    @staticmethod
    def command(cmd, **kwargs):
        from types import SimpleNamespace
        return SimpleNamespace(stdout=KEY + '\n' if cmd[-1] == 'public-key' else '')

    def call(self, path, body=None, **headers):
        data = None if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
        headers = dict({'Cookie': self.cookie, 'X-Setup': '1'}, **headers)
        request = urllib.request.Request('http://127.0.0.1:%d%s' % (self.web, path), data, headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as r:
                self.cookie = (r.headers.get('Set-Cookie') or self.cookie).split(';')[0]
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read()

    def unlock(self):
        self.cookie = store.COOKIE + '=' + store.new_session('session')

    def test_login_is_required(self):
        for path in ('/install/test', '/install/save', '/install/import', '/install/cancel'):
            self.assertEqual(self.call(path, {})[0], 401)
        self.assertEqual(self.call('/install/state')[0], 401)
        self.unlock()
        self.assertEqual(self.call('/install/state')[0], 200)
        self.assertEqual(self.call('/install/test', self.form, **{'X-Setup': '0'})[0], 403)

    def test_full_install(self):
        self.unlock()
        status, body = self.call('/install/save', {'mode': 'shadow'})
        self.assertEqual(status, 400)  # No successful test yet.
        result = json.loads(self.call('/install/test', self.form)[1])
        self.assertTrue(result['ok'], result)
        self.assertFalse(store.path().exists())  # Testing writes nothing.
        self.assertEqual(self.call('/install/save', {'mode': 'active'})[0], 400)  # Not confirmed.
        self.assertEqual(self.call('/install/save', {'mode': 'active', 'stopped': True})[0], 200)
        for _ in range(200):  # The answer is sent first, then the restart is asked for.
            if self.restarts:
                break
            time.sleep(0.01)
        self.assertEqual(self.restarts, [1])
        self.assertEqual(store.setting('config')['registration']['key'], SECRET)
        self.assertEqual([p['allowed_ips'] for p in store.snapshot()[0]], ['100.100.100.5/32,10.9.0.0/24'])
        for name in ('cutover-approved', nas_install.ACTIVE, nas_install.COMPLETE):
            self.assertTrue((self.state / name).exists())

    def test_shadow_install_does_not_approve_control(self):
        self.unlock()
        self.call('/install/test', self.form)
        self.assertEqual(self.call('/install/save', {'mode': 'shadow'})[0], 200)
        self.assertFalse((self.state / 'cutover-approved').exists())

    def test_wrong_key_and_closed_port_are_explained(self):
        self.unlock()
        result = json.loads(self.call('/install/test', dict(self.form, key='z' * 40))[1])
        self.assertFalse(result['ok'])
        self.assertIn('Khóa đăng ký không khớp', result['steps'][-1]['detail'])
        result = json.loads(self.call('/install/test', dict(self.form, port='1'))[1])
        self.assertEqual(result['steps'][-1]['name'], 'Kết nối tới Controller')
        self.assertFalse(store.path().exists())

    def test_import_never_returns_the_key(self):
        self.unlock()
        config = {'controller': '127.0.0.1', 'port': self.controller, 'interface': 'wg5', 'wg_ip': '100.100.100.100',
                  'debug': True, 'registration': {'enabled': True, 'key': SECRET, 'role': 'gateway'}}
        (self.state / 'config.json').write_text(json.dumps(config))
        for body in (b'', json.dumps(config).encode()):
            status, answer = self.call('/install/import', body)
            self.assertEqual(status, 200)
            self.assertNotIn(SECRET.encode(), answer + self.call('/install/state')[1])
        self.assertTrue(json.loads(self.call('/install/test', dict(self.form, key=''))[1])['ok'])
        self.assertEqual(self.call('/install/import', b'[]')[0], 400)

    def test_invalid_fields(self):
        self.unlock()
        for change in ({'controller': 'http://x'}, {'port': '0'}, {'key': 'short'}, {'role': 'client'},
                       {'selection': 'eth0|1.2.3.4'}, {'sync_interval': '0'}):
            self.assertEqual(self.call('/install/test', dict(self.form, **change))[0], 400, change)

    def test_find_suggests_an_address(self):
        self.assertEqual(self.call('/install/find', {'selection': 'wg5|100.100.100.100'})[0], 401)
        self.unlock()
        self.assertEqual(self.call('/install/find', {'selection': 'eth0|1.1.1.1'})[0], 400)
        with patch.object(setup.nas_discover, 'find', return_value={'controller': '100.100.100.1'}) as find:
            self.assertEqual(json.loads(self.call('/install/find', {'selection': 'wg5|100.100.100.100'})[1])['controller'], '100.100.100.1')
        self.assertEqual(find.call_args.args, ('wg5', '100.100.100.100', '100.100.100.0/24', '', (9555, 9000)))

    def test_port_manages_only_its_interface(self):
        with patch.object(setup, 'INTERFACE', 'wg9'):
            self.assertEqual({i['interface'] for i in setup.interfaces()}, {'wg9'})
