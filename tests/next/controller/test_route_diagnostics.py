"""One peer's authorized ping jobs, signed replies and Controller fallback."""
from contextlib import ExitStack, closing
from pathlib import Path
import base64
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
from modules import agent_registration, agent_wait, client_config, route_analysis, route_diagnostics as diag, route_web


class RouteTests(unittest.TestCase):
    def test_vpn_addresses_follow_current_controller_subnet(self):
        from ipaddress import ip_network
        for subnet, inside, outside in (('10.44.0.0/24', '10.44.0.9', '10.8.0.9'),
                                        ('172.21.16.0/20', '172.21.19.7', '172.21.32.1')):
            network = ip_network(subnet)
            self.assertEqual(diag.vpn_address(inside, network), inside)
            for address in (outside, '1.1.1.1', '8.8.8.8', 'invalid'):
                self.assertIsNone(diag.vpn_address(address, network))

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
        stack.enter_context(patch.object(diag, 'owner_for', side_effect=lambda s: 'controller' if s == 'controller' else self.public))
        stack.enter_context(patch.object(client_config, 'described', return_value={'version': 'same'}))
        self.permissions = {'10.8.0.2': {'10.8.0.1', '10.8.0.4', '1.1.1.1', '8.8.8.8'},
                            '10.8.0.3': {'10.8.0.1', '10.8.0.4'},
                            'controller': {'10.8.0.4', '1.1.1.1', '8.8.8.8'}}
        for source in ('10.8.0.2', '10.8.0.3'):
            diag.note_capable(source, self.public, connect, ping=True)

    def create(self, source='10.8.0.2', **kw):
        return diag.create_round(source, permissions=self.permissions, local=False, **kw)

    def request(self, client=False, capability=True):
        req = {'cmd': 'client_wait_v1' if client else 'agent_wait_v1',
               'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), 'version': 'same'}
        if client:
            req['public_key'] = self.public
        else:
            req.update(gateway_ip='10.8.0.2', session_id=self.token)
        if capability:
            req.update(diag_v=1, ping_v=1)
        req['signature'] = agent_registration.sign_request(req, self.key)
        return req

    def test_one_peer_only_and_internet_targets(self):
        rid = self.create()
        view = diag.round_view('10.8.0.2')
        self.assertEqual(view['round']['id'], rid)
        own = [c for c in view['cells'] if c['source'] == '10.8.0.2']
        self.assertEqual({c['target'] for c in own}, self.permissions['10.8.0.2'])
        self.assertFalse(any(c['source'] == '10.8.0.3' for c in view['cells']))
        self.assertIsNone(diag.round_view('10.8.0.3')['round'])
        with self.assertRaises(ValueError):
            self.create('controller')
        with self.assertRaises(ValueError):
            self.create('10.8.0.99')

    def test_old_agents_sync_without_jobs(self):
        diag.note_unsupported(self.public)
        self.create()
        self.assertEqual({c['state'] for c in diag.round_view('10.8.0.2')['cells']}, {'unsupported'})
        for client in (False, True):
            req = self.request(client, capability=False)
            with patch.object(agent_wait, 'hold', side_effect=lambda known, current, **kw: current()):
                answer = (client_config.client_wait if client else agent_wait.agent_wait)(req)
            self.assertEqual(answer, {'status': 'ok', 'version': 'same'})
        self.assertIsNone(diag.take('10.8.0.2', owner=self.public, ping=True))

    def test_long_poll_wakes_and_offer_is_bound(self):
        for client, source in ((False, '10.8.0.2'), (True, '10.8.0.3')):
            req, answers = self.request(client), []
            wait = client_config.client_wait if client else agent_wait.agent_wait
            thread = threading.Thread(target=lambda: answers.append(wait(req)), daemon=True)
            thread.start()
            time.sleep(.2)
            self.create(source)
            thread.join(4)
            self.assertFalse(thread.is_alive())
            envelope = answers[0]['diagnostics']
            self.assertIsNotNone(route_probe.verified(self.key, source, req['nonce'], envelope))
            self.assertIsNone(route_probe.verified(self.key, source, 'old', envelope))
            self.assertIsNone(route_probe.verified('wrong', source, req['nonce'], envelope))

    def test_signed_result_single_use_and_expiry(self):
        self.create()
        job = diag.take('10.8.0.2', owner=self.public, ping=True)
        result = {'ping': {'status': 'missing'}}
        self.assertFalse(diag.record('10.8.0.3', job, result, owner=self.public))
        self.assertFalse(diag.record('10.8.0.2', dict(job, target='10.8.0.99'), result, owner=self.public))
        self.assertFalse(diag.record('10.8.0.2', job, result, now=job['expires'], owner=self.public))
        req = {'cmd': 'agent_route_result_v1', 'gateway_ip': '10.8.0.2', 'session_id': self.token,
               'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), 'job': job, 'result': result}
        self.assertEqual(diag.agent_result(dict(req, signature='bad'))['status'], 'error')
        req['signature'] = agent_registration.sign_request(req, self.key)
        self.assertEqual(diag.agent_result(req)['status'], 'ok')
        self.assertEqual(diag.agent_result(req)['status'], 'error')

    def test_live_batch_and_authenticated_preview(self):
        for client, source in ((False, '10.8.0.2'), (True, '10.8.0.3')):
            self.permissions[source] = {'10.8.0.%d' % n for n in range(10, 24)}
            self.create(source)
            req = dict(self.request(client), ping_live_v=1)
            req['signature'] = agent_registration.sign_request(req, self.key)
            reply = (client_config.client_wait if client else agent_wait.agent_wait)(req)
            jobs = [route_probe.verified(self.key, source, req['nonce'], e) for e in reply['diagnostics']]
            self.assertEqual(len({j['target'] for j in jobs}), 12)
            self.assertFalse(diag.response(req, source, self.key, self.public))
            job = jobs[0]
            partial = {'preview_ms': 11}
            for value in (-1, 60001, True, '1', float('nan')):
                self.assertFalse(diag.record(source, job, {'preview_ms': value}, owner=self.public))
            self.assertFalse(diag.record(source, job, partial, owner='other'))
            self.assertFalse(diag.record(source, job, partial, owner=self.public, now=job['expires']))
            post = self.request(client)
            post.update(cmd='client_route_result_v1' if client else 'agent_route_result_v1',
                        job=job, result=partial)
            receive = diag.client_result if client else diag.agent_result
            self.assertEqual(receive(post)['status'], 'error')
            post['signature'] = agent_registration.sign_request(post, self.key)
            self.assertEqual(receive(post)['status'], 'ok')
            self.assertFalse(diag.record(source, job, partial, owner=self.public))
            def cell():
                return next(c for c in diag.round_view(source)['cells'] if c['target'] == job['target'])
            self.assertEqual((cell()['state'], cell()['preview_ms'], cell()['last']), ('running', 11, None))
            final = {'ping': {'status': 'ok', 'sent': 4, 'received': 3, 'ms': [11, 12, 19]}}
            self.assertTrue(diag.record(source, job, final, owner=self.public))
            self.assertEqual(cell()['last']['result'], final)
            self.assertNotIn('preview_ms', cell())
            self.assertFalse(diag.record(source, job, partial, owner=self.public))
            self.assertFalse(diag.record(source, job, final, owner=self.public))

    def test_beta1385_gets_single_envelopes_and_four_slots(self):
        source = '10.8.0.2'
        self.permissions[source] = {'10.8.0.%d' % n for n in range(10, 24)}
        self.create(source)
        req = self.request()
        for _ in range(4):
            envelope = diag.response(req, source, self.key, self.public)['diagnostics']
            self.assertTrue(route_probe.verified(self.key, source, req['nonce'], envelope))
        self.assertEqual(diag.response(req, source, self.key, self.public), {})

    def test_incremental_results_and_fallback(self):
        self.create()
        now = int(time.time())
        jobs = [diag.take('10.8.0.2', now=now, owner=self.public, ping=True) for _ in range(4)]
        self.assertTrue(all(jobs))
        self.assertIsNone(diag.take('10.8.0.2', now=now, owner=self.public, ping=True))
        failed = {'ping': {'status': 'failed', 'sent': 4, 'received': 0, 'ms': []}}
        good = {'ping': {'status': 'ok', 'sent': 4, 'received': 4, 'ms': [18] * 4}}
        self.assertTrue(diag.record('10.8.0.2', jobs[0], failed, now=now, owner=self.public))
        own = [c for c in diag.round_view('10.8.0.2')['cells'] if c['source'] == '10.8.0.2']
        self.assertEqual(sum(c['state'] == 'done' for c in own), 1)
        for job in jobs[1:]:
            self.assertTrue(diag.record('10.8.0.2', job, good, now=now, owner=self.public))
        fallback = diag.take('controller', now=now, ping=True)
        self.assertEqual(fallback['target'], jobs[0]['target'])
        self.assertTrue(diag.record('controller', fallback, good, now=now))
        view = diag.round_view('10.8.0.2')
        route_analysis.annotate(view['cells'], '10.8.0.1', now, now)
        route_analysis.paths(view['cells'], '10.8.0.1')
        self.assertEqual(next(c for c in view['cells'] if c['source'] == 'controller' and c['state'] == 'done')['analysis']['avg'], 18)

    def test_controller_fallback_runs_concurrently(self):
        self.create()
        now = int(time.time())
        failed = {'ping': {'status': 'failed', 'sent': 4, 'received': 0, 'ms': []}}
        for _ in range(4):
            job = diag.take('10.8.0.2', now=now, owner=self.public, ping=True)
            self.assertTrue(diag.record('10.8.0.2', job, failed, now=now, owner=self.public))
        entered, release, lock, calls = threading.Event(), threading.Event(), threading.Lock(), []
        def probe(target):
            with lock:
                calls.append(target)
                if len(calls) == 3:
                    entered.set()
            release.wait(5)
            return {'ping': {'status': 'ok', 'sent': 4, 'received': 4, 'ms': [1] * 4}}
        with patch.object(route_probe, 'run', side_effect=probe):
            thread = threading.Thread(target=diag.run_local)
            thread.start()
            try:
                self.assertTrue(entered.wait(5))
            finally:
                release.set()
                thread.join(10)
            self.assertFalse(thread.is_alive())

    def test_heartbeat_throttled_and_offline(self):
        now = int(time.time())
        with closing(diag.db()) as con, con:
            con.execute('UPDATE route_ping_capabilities SET seen=? WHERE source=?', (now, '10.8.0.2'))
        with patch.object(diag.time, 'time', return_value=now):
            diag.note_capable('10.8.0.2', self.public, diag.db_readonly, ping=True)
        with patch.object(diag, 'db', side_effect=AssertionError('unexpected write')), \
                patch.object(diag.time, 'time', return_value=now + 29):
            diag.note_capable('10.8.0.2', self.public, diag.db_readonly, ping=True)
        self.create(now=now)
        own = [c for c in diag.round_view('10.8.0.2', now=now + 91)['cells'] if c['source'] == '10.8.0.2']
        self.assertEqual({c['state'] for c in own}, {'offline'})

    def test_web_rejects_global_and_unknown_sources(self):
        with patch.object(diag, 'inventory', return_value=self.permissions):
            for source in (None, 'all', 'controller', '10.8.0.99'):
                with self.assertRaises(Exception):
                    route_web.create({'source': source})


if __name__ == '__main__':
    unittest.main()
