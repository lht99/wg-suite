"""Admin traces and device samples are isolated from manual peer Ping."""
import json
import subprocess
import threading
import time
import unittest
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import patch

import test_route_diagnostics as fixture
import test_admin_api
import peer_checks as checks
from modules import peer_checks_api as api


class Checks(unittest.TestCase):
    def test_probe_cadence_recovers_from_offline(self):
        case = fixture.RouteTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        source, owner, target = '10.8.0.2', case.public, '10.8.0.1'
        api.note(dict(case.request(), checks_v=1), source, owner)
        with closing(api.diag.db()) as con, con:
            con.execute('CREATE TABLE gateways(wg_ip,public_key,role)')
            con.execute("INSERT INTO gateways VALUES(?,?,'gateway')", (source, owner))
        now = int(time.time())
        links = {source: {'links': {target: {'ping_interval': 60}}}}
        with patch.object(api.diag, 'inventory', return_value={source: {target}}), \
                patch.object(api.time, 'time', side_effect=lambda: clock[0]):
            clock = [now]
            def count():
                api.devices({'start': 'yes'}, links, target)
                with closing(api.diag.db()) as con, con:
                    return con.execute("SELECT count(*) FROM peer_checks WHERE kind='device'").fetchone()[0]
            self.assertEqual(count(), 1)
            with closing(api.diag.db()) as con, con:
                con.execute("UPDATE peer_checks SET state='done'")
            clock[0] += 59
            self.assertEqual(count(), 1)
            clock[0] += 1
            self.assertEqual(count(), 2)
            links[source]['links'][target]['ping_interval'] = 10
            clock[0] += 9
            self.assertEqual(count(), 2)
            clock[0] += 1
            self.assertEqual(count(), 3)

    def test_literals(self):
        self.assertEqual(checks.destination('10.8.0.3', {'10.8.0.3'}), '10.8.0.3')
        for ip in ('1.1.1.1', '8.8.8.8', '2606:4700:4700::1111'):
            self.assertEqual(checks.destination(ip, set()), ip)
        for bad in ('localhost', '10.8.0.4', '127.0.0.1', '::1', '::ffff:127.0.0.1',
                    '8.8.8.8 ', '1.1.1.1\n', '8.8.8.8;id', '1.1.1.1/32', '-h', None, 1):
            self.assertRaises(ValueError, checks.destination, bad, set())

    def test_commands(self):
        for win in (False, True):
            def run(args, **options):
                self.assertFalse(options.get('shell'))
                self.assertEqual(args[args.index('-h' if win else '-m')+1], '20')
                self.assertEqual(args[-1], '10.8.0.3')
                text = (' 1   <1 ms   2 ms   3 ms  10.8.0.1\n' if win else '1 10.8.0.1 2.0 ms\n')
                text += ' 2 * * * Request timed out.\n 3 10.8.0.3 14 ms\n'
                return SimpleNamespace(stdout=text.encode(), returncode=0)
            r = checks.trace('10.8.0.3', windows=win, which=str, execute=run)
            self.assertTrue(checks.valid('trace', r))
            self.assertEqual(r['hops'], [['10.8.0.1', 2], [None, None], ['10.8.0.3', 14]])
            self.assertFalse(checks.valid('trace', dict(r, hops=r['hops']*8)))
            self.assertEqual(checks.trace('10.8.0.3', windows=win, which=lambda _: None)['status'], 'missing')
        def timeout(*args, **kw):
            raise subprocess.TimeoutExpired('trace', 26, output=b'1 *\n2 *\n')
        self.assertEqual(checks.trace('10.8.0.3', which=str, execute=timeout)['hops'], [[None, None]]*2)
        with patch.object(checks.shutil, 'which', return_value=None):
            self.assertEqual(checks.ping('10.8.0.3')['status'], 'missing')
        with patch.object(checks.shutil, 'which', return_value='ping'), patch.object(subprocess, 'run', side_effect=timeout):
            self.assertEqual(checks.ping('10.8.0.3')['times'], [])

    def test_signed_checks(self):
        case = fixture.RouteTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        source, owner = '10.8.0.2', case.public
        req = dict(case.request(), checks_v=1)
        api.note(req, source, owner)
        with patch.object(api.diag, 'inventory', return_value=case.permissions):
            self.assertRaises(api.Invalid, api.create, dict(source=source, target='10.8.0.99'))
            job_id = api.create(dict(source=source, target='1.1.1.1'))
            self.assertRaises(api.Invalid, api.create, dict(source=source, target='8.8.8.8'))
        self.assertFalse(api.next_job(source, owner, {}))
        envelope = api.next_job(source, owner, req, case.key)['peer_check']
        done = threading.Event()
        def send(job, result):
            self.assertFalse(api.record(source, job, result, 'wrong'))
            self.assertTrue(api.record(source, job, result, owner))
            self.assertFalse(api.record(source, job, result, owner))
            done.set()
        with patch.object(checks, 'trace', return_value={'status': 'missing'}):
            self.assertFalse(checks.accept(envelope, case.key, source, 'old', send))
            self.assertTrue(checks.accept(envelope, case.key, source, req['nonce'], send))
            self.assertTrue(done.wait(3))
            self.assertFalse(checks.accept(envelope, case.key, source, req['nonce'], send))
        self.assertEqual(api.view(job_id)['result']['status'], 'missing')
        self.assertIsNone(api.diag.round_view(source)['round'])
        targets = {'10.8.0.%d' % i for i in range(5, 45)}
        with closing(api.diag.db()) as con, con:
            con.execute('CREATE TABLE gateways(wg_ip,public_key,role)')
            con.execute("INSERT INTO gateways VALUES(?,?,'gateway')", (source, owner))
        with patch.object(api.diag, 'inventory', return_value={source: targets, 'controller': targets}):
            self.assertEqual(len(api.devices({'start':'yes'})['checks'][source]), 40)
            api.devices({'start':'yes'})
            controller = '10.8.0.1'
            with patch.object(api.diag, 'inventory', return_value={source: {controller}, 'controller': targets | {controller}}):
                dark = {source: {'controller_state': 'offline'}}
                self.assertIn(source, api.devices({'start':'yes'}, dark, controller)['controller'])
                dark[source]['controller_state'] = 'online'
                self.assertIn(source, api.devices({'start':'yes'}, dark, controller)['controller'])
            self.assertEqual(sum(bool(api.next_job(source, owner, req, case.key)) for _ in range(15)), 12)
            with patch.object(api.time, 'time', return_value=time.time()+100):
                self.assertEqual(api.devices({})['agents'][source], 'offline')
            api.note({}, source, owner)
            self.assertEqual(api.devices({})['agents'][source], 'unsupported')

    def test_roaming(self):
        case = test_admin_api.StoreTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        _, rev = case.store.get_link(case.gw, case.peer)
        case.store.set_link(case.gw, case.peer, True, '"' + rev + '"')
        now = int(time.time())
        def report(ip, handshake, seen):
            data = {'peer_reported_at':seen, 'endpoints':{case.peer:ip+':1234'},
                    'peers':[{'wg_ip':case.peer,'handshake':handshake}]}
            (case.db.parent/'controller-agent-acks.json').write_text(json.dumps({'version':2, 'reports':{case.gw:data}}))
            return case.store.health()['peer_presence'][case.peer].get('public_ip')
        self.assertEqual(report('1.1.1.1', now-8, now), '1.1.1.1')
        self.assertEqual(report('8.8.8.8', now-2, now), '8.8.8.8')
        self.assertIsNone(report('8.8.8.8', now-181, now))
        self.assertIsNone(report('8.8.8.8', now-2, now-15))
        self.assertIsNone(report('10.8.0.5', now-1, now))
