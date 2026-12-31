"""Exercise route jobs with real signing, long polls and a temporary database."""
from contextlib import ExitStack, closing
from pathlib import Path
import base64
import os
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

folder = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(folder / 'app/next/controller'), str(folder / 'app/common')]
import route_probe
from modules import agent_registration, agent_wait, client_config, route_diagnostics as diag


class RouteTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = stack.enter_context(tempfile.TemporaryDirectory())
        path = Path(root) / 'test.db'
        sqlite3.connect(path).close()
        connect = lambda: sqlite3.connect(path, timeout=5)
        for module, name in ((diag, 'db'), (diag, 'db_readonly'), (agent_wait, 'db_readonly'), (client_config, 'db_readonly')):
            stack.enter_context(patch.object(module, name, connect))
        self.public = base64.b64encode(b'a' * 32).decode()
        self.token = secrets.token_hex(32)
        master = 'k' * 64
        self.key = agent_registration.session_key(master, self.token)
        stack.enter_context(patch.dict(agent_registration._SESSIONS,
            {self.token: ('10.8.0.2', self.public, time.time() + 300, master)}))
        stack.enter_context(patch.object(agent_wait, 'version', return_value='same'))
        stack.enter_context(patch.object(client_config, 'client_key', return_value=self.key))
        stack.enter_context(patch.object(diag, 'client_source', return_value='10.8.0.3'))
        stack.enter_context(patch.object(diag, 'owner_for', return_value=self.public))
        stack.enter_context(patch.object(client_config, 'described', return_value={'version': 'same'}))

    def request(self, client=False, capability=True):
        req = {'cmd': 'client_wait_v1' if client else 'agent_wait_v1',
               'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), 'version': 'same'}
        if client:
            req['public_key'] = self.public
        else:
            req.update(gateway_ip='10.8.0.2', session_id=self.token)
        if capability:
            req['diag_v'] = 1
        req['signature'] = agent_registration.sign_request(req, self.key)
        return req

    def test_waits_wake_without_config_change(self):
        answers, requests = {}, [self.request(), self.request(True)]
        def wait(i):
            answers[i] = (agent_wait.agent_wait if i == 0 else client_config.client_wait)(requests[i])
        threads = [threading.Thread(target=wait, args=(i,), daemon=True) for i in range(2)]
        for thread in threads:
            thread.start()
        time.sleep(0.3)
        diag.create_round(permissions={'10.8.0.2': {'10.8.0.4'}, '10.8.0.3': {'10.8.0.4'}}, local=False)
        for thread in threads:
            thread.join(4)
            self.assertFalse(thread.is_alive())
        for i, source in enumerate(('10.8.0.2', '10.8.0.3')):
            self.assertEqual(answers[i]['version'], 'same')
            envelope = answers[i]['diagnostics']
            self.assertIsNotNone(route_probe.verified(self.key, source, requests[i]['nonce'], envelope))
            self.assertIsNone(route_probe.verified(self.key, source, 'old-nonce', envelope))
            self.assertIsNone(route_probe.verified('wrong', source, requests[i]['nonce'], envelope))

    def test_137_without_capability_keeps_normal_sync(self):
        diag.create_round(permissions={'10.8.0.2': {'10.8.0.4'}, '10.8.0.3': {'10.8.0.4'}}, local=False)
        for client in (False, True):
            req = self.request(client, capability=False)
            with patch.object(agent_wait, 'hold', side_effect=lambda known, current, **kw: current()):
                answer = (client_config.client_wait if client else agent_wait.agent_wait)(req)
            self.assertEqual(answer, {'status': 'ok', 'version': 'same'})
            self.assertTrue(diag.pending('10.8.0.3' if client else '10.8.0.2'))

    def test_results_are_bound_and_single_use(self):
        with self.assertRaises(ValueError):
            diag.create_round([('10.8.0.2', '10.8.0.9')],
                              permissions={'10.8.0.2': {'10.8.0.4'}}, local=False)
        diag.create_round(permissions={'10.8.0.2': {'10.8.0.4'}}, local=False)
        job = diag.take('10.8.0.2')
        result = {'ping': {'status': 'missing'}, 'trace': {'status': 'missing'}}
        self.assertFalse(diag.record('10.8.0.2', job, result, owner='different-machine'))
        self.assertFalse(diag.record('10.8.0.3', job, result))
        self.assertFalse(diag.record('10.8.0.2', dict(job, target='10.8.0.9'), result))
        self.assertFalse(diag.record('10.8.0.2', job, result, now=job['expires']))
        self.assertFalse(diag.record('10.8.0.2', job, {'unexpected': True}))
        self.assertTrue(diag.record('10.8.0.2', job, result))
        self.assertFalse(diag.record('10.8.0.2', job, result))

    def test_signed_result_rejects_bad_and_replayed_nonce(self):
        diag.create_round(permissions={'10.8.0.2': {'10.8.0.4'}}, local=False)
        job = diag.take('10.8.0.2')
        req = {'cmd': 'agent_route_result_v1', 'gateway_ip': '10.8.0.2', 'session_id': self.token,
               'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), 'job': job,
               'result': {'ping': {'status': 'missing'}, 'trace': {'status': 'missing'}}}
        self.assertEqual(diag.agent_result(dict(req, signature='bad'))['status'], 'error')
        req['signature'] = agent_registration.sign_request(req, self.key)
        self.assertEqual(diag.agent_result(req)['status'], 'ok')
        self.assertEqual(diag.agent_result(req)['status'], 'error')

    def test_client_result_requires_its_own_signature(self):
        diag.create_round(permissions={'10.8.0.3': {'10.8.0.4'}}, local=False)
        job = diag.take('10.8.0.3')
        req = {'cmd': 'client_route_result_v1', 'public_key': self.public, 'timestamp': int(time.time()),
               'nonce': secrets.token_hex(16), 'job': job,
               'result': {'ping': {'status': 'missing'}, 'trace': {'status': 'missing'}}}
        self.assertEqual(diag.client_result(dict(req, signature='bad'))['status'], 'error')
        req['signature'] = agent_registration.sign_request(req, self.key)
        self.assertEqual(diag.client_result(req)['status'], 'ok')
        self.assertEqual(diag.client_result(req)['status'], 'error')
