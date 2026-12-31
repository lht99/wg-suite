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
from modules import route_web, route_analysis


class RouteTests(unittest.TestCase):
    def test_ping_heartbeat_is_written_at_most_every_30_seconds(self):
        now = int(time.time())
        with patch.object(diag.time, 'time', return_value=now):
            diag.note_capable('10.8.0.2', self.public, diag.db_readonly, ping=True)
        with patch.object(diag, 'db', side_effect=AssertionError('unexpected write')), \
                patch.object(diag.time, 'time', return_value=now + diag.SEEN_INTERVAL - 1):
            diag.note_capable('10.8.0.2', self.public, diag.db_readonly, ping=True)
        with patch.object(diag.time, 'time', return_value=now + diag.SEEN_INTERVAL):
            diag.note_capable('10.8.0.2', self.public, diag.db_readonly, ping=True)
        with closing(diag.db_readonly()) as con:
            self.assertEqual(con.execute('SELECT seen FROM route_ping_capabilities WHERE source=?',
                                         ('10.8.0.2',)).fetchone()[0], now + diag.SEEN_INTERVAL)

    def test_ping_jobs_are_bounded_per_source(self):
        source = '10.8.0.2'
        diag.note_capable(source, self.public, diag.db_readonly, ping=True)
        targets = {'10.8.0.%d' % n for n in range(3, 9)}
        diag.create_round(permissions={source: targets}, local=False, ping_only=True)
        now = int(time.time())
        jobs = [diag.take(source, now=now, owner=self.public, ping=True) for _ in range(diag.SOURCE_PARALLEL)]
        self.assertTrue(all(jobs))
        self.assertIsNone(diag.take(source, now=now, owner=self.public, ping=True))
        result = {'ping': {'status': 'ok', 'sent': 4, 'received': 4, 'ms': [1] * 4}}
        for job in jobs:
            self.assertTrue(diag.record(source, job, result, now=now, owner=self.public))
        self.assertIsNone(diag.take(source, now=now, owner=self.public, ping=True))
        self.assertIsNotNone(diag.take(source, now=now + diag.GAP, owner=self.public, ping=True))

    def test_controller_runs_ping_jobs_in_parallel(self):
        targets = {'10.8.0.%d' % n for n in range(3, 7)}
        diag.create_round(permissions={'controller': targets}, local=False, ping_only=True)
        entered, release, lock = threading.Event(), threading.Event(), threading.Lock()
        calls = []
        def probe(target, *, ping_only):
            self.assertTrue(ping_only)
            with lock:
                calls.append(target)
                if len(calls) == len(targets):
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
        self.assertEqual({c['state'] for c in diag.matrix()['cells']}, {'done'})

    def test_ping_round_requires_ping_capability(self):
        permissions = {'10.8.0.2': {'10.8.0.4'}, '10.8.0.3': {'10.8.0.4'}}
        diag.note_capable('10.8.0.2', self.public, diag.db_readonly, ping=True)
        diag.create_round(permissions=permissions, local=False, ping_only=True)
        self.assertFalse(diag.pending('10.8.0.2', owner=self.public))
        job = diag.take('10.8.0.2', owner=self.public, ping=True)
        self.assertEqual(job['mode'], 'ping')
        self.assertIsNone(diag.take('10.8.0.3', owner=self.public, ping=True))
        result = {'ping': {'status': 'ok', 'sent': 4, 'received': 1, 'ms': [12]}}
        self.assertFalse(diag.record('10.8.0.2', job, dict(result, trace={'status': 'missing'}), owner=self.public))
        self.assertTrue(diag.record('10.8.0.2', job, result, owner=self.public))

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
        diag.note_capable('10.8.0.2', self.public, connect)
        diag.note_capable('10.8.0.3', self.public, connect)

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
        with closing(diag.db()) as con, con:
            con.execute('DELETE FROM route_capabilities')
        diag.create_round(permissions={'10.8.0.2': {'10.8.0.4'}, '10.8.0.3': {'10.8.0.4'}}, local=False)
        for client in (False, True):
            req = self.request(client, capability=False)
            with patch.object(agent_wait, 'hold', side_effect=lambda known, current, **kw: current()):
                answer = (client_config.client_wait if client else agent_wait.agent_wait)(req)
            self.assertEqual(answer, {'status': 'ok', 'version': 'same'})
            self.assertFalse(diag.pending('10.8.0.3' if client else '10.8.0.2'))
        self.assertEqual([c['state'] for c in diag.matrix()['cells']], ['unsupported', 'unsupported'])
        with closing(diag.db()) as con:
            self.assertEqual(con.execute('SELECT count(*) FROM route_jobs').fetchone()[0], 0)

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

    def test_downgrade_and_last_measurement(self):
        diag.create_round(permissions={'10.8.0.2': {'10.8.0.4'}}, local=False)
        job = diag.take('10.8.0.2')
        result = {'ping': {'status': 'missing'}, 'trace': {'status': 'missing'}}
        self.assertTrue(diag.record('10.8.0.2', job, result))
        diag.create_round(permissions={'10.8.0.2': {'10.8.0.4'}}, local=False)
        self.assertEqual(diag.matrix()['cells'][0]['last']['result'], result)
        diag.note_unsupported(self.public, diag.db_readonly)
        cell = diag.matrix()['cells'][0]
        self.assertEqual(cell['state'], 'unsupported')
        self.assertFalse(diag.pending('10.8.0.2'))
        self.assertNotEqual(diag.matrix(now=job['expires'])['round']['id'], None)

    def test_summary_uses_current_pairs_and_marks_suspects(self):
        def cell(source, target, state, loss=None, avg=None, quality='unknown'):
            return {'source': source, 'target': target, 'state': state,
                    'analysis': {'loss': loss, 'avg': avg, 'quality': quality}}
        cells = [cell('controller', '10.8.0.2', 'done', 0, 10, 'good'),
                 cell('10.8.0.2', '1.1.1.1', 'done', 25, 200, 'warn'),
                 cell('10.8.0.3', '8.8.8.8', 'expired'),
                 cell('10.8.0.4', '8.8.8.8', 'unsupported')]
        s = route_analysis.summary(cells, '10.8.0.1')
        self.assertEqual((s['avg'], s['p95'], s['loss']), (105, 200, 12.5))
        self.assertEqual(s['counts'], {'good': 1, 'warn': 2, 'bad': 1})
        self.assertEqual(s['slowest']['source'], '10.8.0.2')
        self.assertEqual(s['bottleneck'], '10.8.0.2')
        self.assertIsNone(route_analysis.summary(cells[:1], '10.8.0.1')['bottleneck'])
        self.assertIsNone(route_analysis.summary([], '10.8.0.1')['p95'])

    def test_names_reads_controller_and_gateway_labels(self):
        def connect():
            con = sqlite3.connect(':memory:')
            con.execute('CREATE TABLE gateways(wg_ip TEXT, public_key TEXT)')
            con.execute('INSERT INTO gateways VALUES(?,?)', ('10.8.0.2', self.public))
            return con
        with patch.object(route_web, 'db_readonly', connect), patch.object(
                agent_registration, '_controller_wg_ip', return_value='10.8.0.1'), patch(
                'peer_issue.rows', return_value=[]):
            labels, keys = route_web.names()
        self.assertEqual(labels['10.8.0.1'], 'Controller')
        self.assertEqual(keys[self.public], '10.8.0.2')

    def test_view_resolves_exit_without_exposing_key(self):
        data = {'cells': [
            {'source': '10.8.0.3', 'target': '1.1.1.1', 'state': 'done', 'last': {'round': 'r', 'result': {
                'exit_peer': self.public, 'ping': {'received': 4}, 'trace': {}}}},
            {'source': '10.8.0.2', 'target': '1.1.1.1', 'state': 'done', 'last': {'round': 'r', 'result': {
                'exit_native': True, 'ping': {'received': 4}, 'trace': {}}}}]}
        with patch.object(route_web.diag, 'matrix', return_value=data), patch.object(
                route_web.diag, 'inventory', return_value={}), patch.object(
                route_web, 'names', return_value=({'10.8.0.2': 'Gateway'}, {self.public: '10.8.0.2'})):
            view = route_web.view({})
        last = view['cells'][0]['last']
        self.assertEqual(last['exit']['name'], 'Gateway')
        self.assertNotIn('exit_peer', last['result'])

    def test_fallback_waits_for_direct_loss(self):
        permissions = {'10.8.0.2': {'10.8.0.1', '10.8.0.4'}, 'controller': {'10.8.0.4'}}
        pairs = {(s, t) for s, targets in permissions.items() for t in targets}
        diag.create_round(pairs, permissions=permissions, fallback_source='10.8.0.2', local=False)
        now = int(time.time())
        self.assertIsNone(diag.take('controller', now=now))
        job = diag.take('10.8.0.2', now=now)
        self.assertEqual(job['target'], '10.8.0.1')
        result = {'ping': {'status': 'ok', 'sent': 4, 'received': 4, 'ms': [1, 1, 1, 1]},
                  'trace': {'status': 'missing'}}
        self.assertTrue(diag.record('10.8.0.2', job, result, now=now))
        job = diag.take('10.8.0.2', now=now + diag.GAP)
        result['ping'] = {'status': 'failed', 'sent': 4, 'received': 0, 'ms': []}
        self.assertTrue(diag.record('10.8.0.2', job, result, now=now + diag.GAP))
        self.assertEqual(diag.take('controller', now=now + diag.GAP)['target'], '10.8.0.4')

    def test_paths_and_private_hops_distinguish_estimates(self):
        import ipaddress
        def cell(source, target, avg, loss, via=None, hops=None):
            return {'source': source, 'target': target, 'state': 'done',
                    'analysis': {'avg': avg, 'loss': loss},
                    'last': {'round': 'r', 'result': {'route_node': via, 'trace': {'hops': hops or []}}}}
        cells = [cell('10.8.0.2', '10.8.0.4', None, 100, '10.8.0.4', [
                    {'hop': 1, 'ip': '10.8.0.1', 'ms': [10]},
                    {'hop': 2, 'ip': '192.0.2.1', 'ms': [20]},
                    {'hop': 3, 'ip': '192.0.2.2', 'ms': [30]}]),
                 cell('10.8.0.2', '10.8.0.1', 10, 0, 'controller'),
                 cell('controller', '10.8.0.4', 15, 0)]
        route_analysis.paths(cells, '10.8.0.1')
        self.assertEqual(cells[0]['analysis']['paths']['via']['ms'], 25)
        self.assertEqual(cells[0]['analysis']['paths']['via']['kind'], 'estimated')
        route_analysis.private_hops(cells, ipaddress.ip_network('10.8.0.0/24'))
        hops = cells[0]['last']['result']['trace']['hops']
        self.assertEqual(len(hops), 2)
        self.assertTrue(hops[1]['internet'])
        self.assertIsNone(hops[1]['ip'])

    def test_exit_follows_only_measured_routes_in_same_round(self):
        first = {'round': 'r', 'result': {'exit_peer': self.public, 'ping': {'received': 4}}}
        second = {'round': 'old', 'result': {'exit_native': True, 'ping': {'received': 4}}}
        cell = {'source': '10.8.0.3', 'target': '1.1.1.1', 'last': first}
        pairs = {('10.8.0.3', '1.1.1.1'): first, ('10.8.0.2', '1.1.1.1'): second}
        self.assertIsNone(route_web.exit_node(cell, pairs, {self.public: '10.8.0.2'}, {}, ''))
        second['round'] = 'r'
        self.assertEqual(route_web.exit_node(cell, pairs, {self.public: '10.8.0.2'}, {}, '')['id'], '10.8.0.2')

    def test_topology_diagnoses_relay_direct_and_reverse(self):
        def measured(source, target, via, times, age=0):
            return {'source': source, 'target': target, 'state': 'done', 'last': {'round': 'r',
                'result': {'route_node': via, 'handshake_age': age,
                    'ping': {'sent': 4, 'received': len(times), 'ms': times},
                    'trace': {'hops': [{'hop': 1, 'ip': None, 'ms': [], 'sent': 3}]}}}}
        a = measured('10.8.0.2', '10.8.0.3', 'controller', [220, 240])
        b = measured('10.8.0.3', '10.8.0.2', '10.8.0.2', [], -1)
        a['previous'] = measured('', '', '', [10, 10, 10, 10])['last']['result']
        route_analysis.annotate([a, b], '10.8.0.1', 100, 90)
        self.assertIn('Relay qua Controller chậm', a['analysis']['notes'])
        self.assertIn('Có dấu hiệu đường về lệch', a['analysis']['notes'])
        self.assertIn('Punch trực tiếp có thể hỏng', b['analysis']['notes'])
        self.assertEqual(a['analysis']['quality'], 'bad')
        self.assertEqual(a['analysis']['comparison']['trend'], 'worse')
        self.assertEqual(a['analysis']['hops'][0]['note'], 'Không trả lời ICMP')

    def test_offline_missing_commands_and_incomplete_relay(self):
        cells = [
            {'source': '10.8.0.2', 'target': '10.8.0.3', 'state': 'done', 'last': {'round': 'r',
             'result': {'route_node': 'controller', 'ping': {'sent': 4, 'received': 0, 'ms': []},
                        'trace': {'status': 'missing'}}}},
            {'source': '10.8.0.3', 'target': '1.1.1.1', 'state': 'pending', 'last': None},
            {'source': '10.8.0.4', 'target': '1.1.1.1', 'state': 'unsupported', 'last': None}]
        route_analysis.annotate(cells, '10.8.0.1', 100, 10)
        self.assertIn('Relay qua Controller không tới đích', cells[0]['analysis']['notes'])
        self.assertIn('Agent có thể mất kết nối hoặc chưa trả lời', cells[1]['analysis']['notes'])
        self.assertIn('Chưa hỗ trợ Ping mới · cần nâng agent', cells[2]['analysis']['notes'])
        self.assertIsNone(cells[0]['analysis']['comparison'])
