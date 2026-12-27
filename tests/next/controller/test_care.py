"""What came with version 113 on the Controller: limits, backups, journal, twins, traffic, codes, own keys, wake-up."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch
import io

import test_gateway_address as base
from test_gateway_address import KEY, NEW, OLD, SECRET, issue
import care
import daily_backup
import device_limit
import diagnose
import gateway_address
import gateway_keys
import identities
import old_state
import peer_registry_apply_v2 as registry
import settings
import shared_config
import totp
import traffic
import wake
from modules import agent_registration as reg, gateway_manager
from settings import Invalid


class CareTests(base.AddressTests):
    """On the pretended Controller of the address tests, with one gateway and one device."""
    def setUp(self):
        super().setUp()
        connect = lambda: sqlite3.connect(self.path)
        for module in (care, device_limit, diagnose, gateway_keys, identities, traffic, wake):
            for name in ('db', 'db_readonly'):
                if hasattr(module, name):
                    item = patch.object(module, name, connect)
                    item.start()
                    self.addCleanup(item.stop)
        self.ip = self.device['wg_ip']
        self.gateway['version'] = '113'

    # The tests of the class above ran already.
    for _name in [n for n in dir(base.AddressTests) if n.startswith('test_')]:
        locals()[_name] = None
    del _name

    def paused(self):
        with closing(sqlite3.connect(self.path)) as con:
            return self.key in issue.paused(con)

    def test_last_day(self):
        day = lambda n: time.strftime('%Y-%m-%d', time.gmtime(time.time() + 7 * 3600 + n * 86400))
        for wrong in ('morgen', day(-1), '2026-13-40', '9999-12-31'):
            with self.assertRaises(Invalid):
                device_limit.choose(self.data, self.ip, self.key, wrong)
        with self.assertRaises(Invalid):  # A gateway has none.
            device_limit.choose(self.data, OLD, KEY, day(1))
        until, _ = device_limit.choose(self.data, self.ip, self.key, day(0))
        self.assertTrue(0 < until - time.time() <= 86400)
        self.assertEqual(device_limit.enforce(self.data), [])
        with patch.object(device_limit.time, 'time', lambda: until + 1):
            self.assertEqual((device_limit.enforce(self.data), self.paused(), device_limit.enforce(self.data)), ([self.ip], True, []))
            self.assertNotIn(self.key, self.wg)
            self.assertEqual(device_limit.choose(self.data, self.ip, self.key, day(5)), (device_limit.end_of(day(5)), True))
        self.assertEqual((self.paused(), self.wg[self.key]), (False, self.ip + '/32'))
        device_limit.choose(self.data, self.ip, self.key, '')
        self.assertEqual(device_limit.view(), {})

    def test_locked_by_hand_stays_locked(self):
        issue.pause(self.data, self.ip, self.key, True)
        device_limit.choose(self.data, self.ip, self.key, time.strftime('%Y-%m-%d', time.gmtime(time.time() + 9 * 86400)))
        self.assertTrue(self.paused())

    def test_journal_is_cut(self):
        with closing(sqlite3.connect(self.path)) as con, con:
            con.execute('DROP TABLE IF EXISTS admin_api_audit')
        self.assertEqual(care.forget(7), 0)
        with closing(sqlite3.connect(self.path)) as con, con:
            con.execute('CREATE TABLE admin_api_audit (id INTEGER PRIMARY KEY, ts INTEGER)')
            con.executemany('INSERT INTO admin_api_audit(ts) VALUES(?)', [(int(time.time()) - d * 86400,) for d in (1, 6, 8, 40, 200) for _ in range(3)])
        self.assertEqual([care.forget(d, 2) for d in (180, 30, 7, 7)], [3, 3, 3, 0])
        self.assertEqual([care.log_days(d) for d in ({}, {'log_days': 7}, {'log_days': 'x'})], [180, 7, 180])

    def test_daily_backup(self):
        with tempfile.TemporaryDirectory() as folder:
            place = Path(folder) / 'backups'
            with patch.object(daily_backup, 'FOLDER', place), patch.object(daily_backup.mover, 'everything', lambda data, password, about: (b'archive', 0) if password is None else self.fail()):
                self.assertTrue(daily_backup.due({}))
                self.assertFalse(daily_backup.due({'daily_backup': {'on': False}}))
                daily_backup.make({})
                self.assertFalse(daily_backup.due({}))
                for n in range(1, 9):
                    (place / ('wg-controller-2020-01-0%d.tgz' % n)).write_bytes(b'old')
                (place / 'mine.txt').write_text('keep')
                daily_backup.make({'daily_backup': {'on': True, 'keep': 3}})
                self.assertEqual([p.name[14:-4] for p in daily_backup.files()][1:], ['2020-01-08', '2020-01-07'])
                self.assertEqual(old_state.unseal(daily_backup.sealed(daily_backup.today().name, 'correct horse'), 'correct horse'), b'archive')
                for wrong in ('../settings.json', 'mine.txt', None, 'wg-controller-2020-01-01.tgz'):
                    with self.assertRaises(Invalid):
                        daily_backup.sealed(wrong, 'correct horse')
                with self.assertRaises(Invalid):
                    daily_backup.sealed(daily_backup.today().name, 'short')
                daily_backup.clear()
                self.assertEqual([p.name for p in place.iterdir()], ['mine.txt'])  # Somebody else put it there.

    def test_backup_without_password_can_be_read_again(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            (state / 'data').mkdir()
            with closing(sqlite3.connect(self.path)) as old, closing(sqlite3.connect(state / 'data/gateway.db')) as new:
                old.backup(new)
            data = dict(self.data, key=SECRET, log_days=30, own_keys='moving', auth={'hash': 'secret'})
            content = old_state.backup(state, data, None)[0]
            about, kept = old_state.look(content)
            self.assertEqual((kept['key'], 'auth' in kept), (SECRET, False))
            with tarfile.open(fileobj=io.BytesIO(content)) as tar:
                self.assertTrue(all(m.mode == 0o600 for m in tar))

    def test_twins(self):
        w, k = shared_config.Watch(), 'key'
        for t, where in enumerate(('1.1.1.1:1', '1.1.1.1:2', '2.2.2.2:1', '3.3.3.3:1', '4.4.4.4:1')):  # A phone that moves on.
            w.look({k: where}, t * 20)
        self.assertEqual(w.found(100), [])
        for t in range(10):  # Two computers behind the same router: only the port differs.
            w.look({k: '9.9.9.9:%d' % (t % 2 + 1), 'other': '5.5.5.5:5', 'none': '(none)'}, 100 + t * 25)
        self.assertEqual((w.found(330), w.found(1200)), ([k], []))

    def test_traffic(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(traffic, 'FILE', Path(folder) / 'traffic.db'):
            now = [0]
            m = traffic.Meter(lambda: now[0])
            names = lambda: {'10.8.0.4': 'A'}
            m.add('vps', {'10.8.0.4': (1000, 2000), '10.8.0.9': (1, 1)}, names)  # Where it starts is not counted.
            m.add('vps', {'10.8.0.4': (1100, 2500), '10.8.0.9': (5, 5)}, names)
            m.add('gw', {'10.8.0.4': (0, 0)}, names)
            self.assertEqual(traffic.view()['machines'], {})
            now[0] = 61
            m.add('gw', {'10.8.0.4': (10, 20)}, names)
            now[0] = 130
            m.add('vps', {'10.8.0.4': (7, 9)}, names)  # The interface started again.
            row = traffic.view()['machines']
            self.assertEqual((list(row), row['A']['down'][-1], row['A']['up'][-1], len(row['A']['up'])), (['A'], 500 + 20 + 9, 100 + 10 + 7, 30))

    def test_codes_of_the_phone(self):
        secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'  # RFC 6238.
        self.assertEqual([totp.code(secret, t // 30) for t in (59, 1111111109, 20000000000)], ['287082', '081804', '353130'])
        at = lambda t: dict(now=lambda: t)
        self.assertEqual((totp.matching(secret, ' 287 082', **at(59)), totp.matching(secret, '287082', **at(85)), totp.matching(secret, '287082', **at(150)), totp.matching(secret, '287082', 1, **at(59))), (1, 1, 0, 0))
        self.assertEqual([totp.matching(secret, g, **at(59)) for g in ('', None, '28708', 'abcdef', '２８７０８２')], [0] * 5)
        auth = dict(settings.new_login('admin', 'a password'), totp=secret)
        settings._FAILED.clear()
        settings._USED['step'] = 0
        with self.assertRaises(settings.NeedCode):
            settings.sign_in(auth, 'admin', 'a password', 'x')
        with self.assertRaises(Invalid) as wrong:
            settings.sign_in(auth, 'admin', 'another one', 'x', given='123')
        self.assertNotIsInstance(wrong.exception, settings.NeedCode)  # Says nothing about the code.
        now = totp.code(secret, int(time.time()) // 30)
        settings.sign_in(auth, 'admin', 'a password', 'x', given=now)
        for _ in range(6):  # Once only, and then not for a while.
            with self.assertRaises(settings.NeedCode):
                settings.sign_in(auth, 'admin', 'a password', 'x', given=now)
        with self.assertRaisesRegex(Invalid, '5 phút'):
            settings.sign_in(auth, 'admin', 'a password', 'x', given=totp.code(secret, int(time.time()) // 30 + 1))
        settings.sign_in(auth, 'admin', 'a password', 'x', ask_code=False)
        settings._FAILED.clear()

    def test_own_keys(self):
        def sign_in(secret, **more):
            request = {'cmd': 'agent_register_v2', 'wg_ip': OLD, 'public_key': KEY, 'role': 'gateway', 'peers': [], 'timestamp': int(time.time()), 'nonce': os.urandom(16).hex(), **more}
            return request, reg.agent_register(dict(request, signature=reg.sign_request(request, secret)))
        own, wanted = gateway_keys.own(KEY), dict(want_own_key=True)
        self.assertNotIn('own_key', sign_in(SECRET, **wanted)[1])  # Not chosen yet.
        self.assertEqual((gateway_keys.for_new(KEY), gateway_keys.view(self.data)['ready']), (SECRET, False))
        with self.assertRaises(Invalid):
            gateway_keys.choose(self.data, 'only')
        self.data = gateway_keys.choose(self.data, 'moving')
        self.assertNotIn('own_key', sign_in(SECRET)[1])  # An agent before 113 does not ask.
        request, answer = sign_in(SECRET, **wanted)
        self.assertEqual(gateway_keys.pairing_crypto.unwrap(SECRET, 'own-key:' + request['nonce'], answer['own_key']).decode(), own)
        with self.assertRaises(ValueError):
            gateway_keys.pairing_crypto.unwrap(SECRET, 'own-key:other', answer['own_key'])
        answer = sign_in(own, **wanted)[1]
        self.assertEqual((answer['status'], 'own_key' in answer, gateway_keys.view(self.data)['ready'], gateway_keys.for_new(KEY)), ('ok', False, True, own))
        session, stamp = answer['session_id'], int(time.time())
        ask = {'cmd': 'agent_export_v3', 'session_id': session, 'gateway_ip': OLD, 'timestamp': stamp, 'nonce': os.urandom(16).hex()}
        signed = lambda secret: reg.agent_export_v3(dict(ask, signature=reg.sign_request(ask, reg.session_key(secret, session))))
        self.assertEqual((signed(SECRET)['status'], signed(own)['status']), ('error', 'ok'))  # The shared key does not open this session.
        self.data = gateway_keys.choose(self.data, 'only')
        self.assertEqual((sign_in(SECRET)[1]['status'], sign_in(gateway_keys.own(self.key))[1]['status'], sign_in(own)[1]['status']), ('error', 'error', 'ok'))
        with self.assertRaises(Invalid):
            gateway_keys.choose(self.data, '')

    def test_wake(self):
        self.gateway['version'] = '112'
        add = {'action': 'add', 'name': ' PC  nhà ', 'mac': 'AA-BB-CC-DD-EE-0F', 'gateway': OLD}
        for wrong in (dict(add, mac='AA:BB'), dict(add, mac='zz:bb:cc:dd:ee:ff'), dict(add, mac='ff:ff:ff:ff:ff:ff'), dict(add, name=''), dict(add, gateway='10.8.0.77'), {'action': 'send', 'id': 5}, {}):
            with self.assertRaises(Invalid):
                wake.change(self.data, wrong)
        wake.change(self.data, add)
        with self.assertRaises(Invalid):
            wake.change(self.data, dict(add, mac='aabbccddee0f'))
        row = wake.view(self.data)['machines'][0]
        self.assertEqual((row['name'], row['mac'], bool(row['why'])), ('PC nhà', 'aa:bb:cc:dd:ee:0f', True))
        with self.assertRaises(Invalid):  # An agent before 113.
            wake.change(self.data, {'action': 'send', 'id': row['id']})
        self.gateway['version'] = '113-win'
        self.assertNotIn('wake', gateway_manager.export_gateway(OLD))
        wake.change(self.data, {'action': 'send', 'id': row['id']})
        order = gateway_manager.export_gateway(OLD)['wake']
        self.assertEqual(order['mac'], row['mac'])
        with closing(sqlite3.connect(self.path)) as con:
            self.assertEqual(wake.order(con, KEY, lambda: time.time() + 61), {})
        said = {'order': order['id'], 'problem': ''}
        with patch.object(wake, 'reports', lambda: {OLD: said}):
            self.assertEqual(wake.view(self.data)['machines'][0]['state'], 'Đã gửi tín hiệu bật')
            said['problem'] = 'x'
            self.assertEqual(wake.view(self.data)['machines'][0]['state'], 'LỖI: x')
        wake.change(self.data, {'action': 'remove', 'id': row['id']})
        self.assertEqual(wake.view(self.data)['machines'], [])

    def test_diagnosis(self):
        health = {'gateways': [{'wg_ip': OLD, 'peer_report_age_seconds': 2, 'agent_version': '90'}], 'route_mismatches': [],
                  'peer_presence': {self.ip: {'gateways': [OLD], 'routes': {OLD: {'state': 'match', 'problem': ''}}, 'gateway_states': {OLD: 'online'}}}}
        now, seen = int(time.time()), {}
        self.gateway['version'] = '113'
        with patch.object(issue, 'traffic', lambda name: seen), patch.object(diagnose.gateway_port, 'view', lambda data: {'ports': {}}):
            look = lambda ip=self.ip, key=self.key, **more: diagnose.look(self.data, ip, key, health, more.get('status', {}), more.get('closed'), more.get('journal', []), now)
            first = look()
            self.assertEqual((first['ok'], first['verdict'].startswith('Kết nối tới VPS: Chưa kết nối')), (False, True))
            seen[self.key] = {'handshake': now - 20, 'endpoint': '1.2.3.4:5'}
            good = look()
            self.assertEqual((good['ok'], [s['ok'] for s in good['steps']]), (True, [True] * 6), good)
            self.assertIn('hai máy', look(status={'shared': {self.key: self.ip}})['verdict'])
            self.assertIn('UDP 51820', look(closed=['TCP 9555', 'UDP 51820'])['verdict'])
            health['peer_presence'][self.ip]['routes'][OLD] = {'state': 'problem', 'problem': 'trùng dải'}
            self.assertIn('trùng dải', look()['verdict'])
            self.gateway['endpoint'] = ''
            self.assertIn('mất kết nối với VPS', look()['verdict'])
            seen[self.key]['handshake'] = now - 7300
            self.assertIn('Mất kết nối 2 giờ', look()['verdict'])
            seen[KEY] = {'handshake': now - 5, 'endpoint': '1.1.1.1:1'}
            gateway = look(OLD, KEY)
            self.assertEqual((gateway['ok'], [s['name'] for s in gateway['steps'] if s['ok'] is None]), (True, ['Phiên bản']))
            health['gateways'][0]['peer_report_age_seconds'] = 400
            self.assertIn('ngừng báo từ 6 phút', look(OLD, KEY)['verdict'])
            issue.pause(self.data, self.ip, self.key, True)
            self.assertIn('tạm khóa', look()['verdict'])
            with self.assertRaises(Invalid):
                look('10.8.0.99')

    def test_new_key_is_kept_after_a_restart(self):
        other = 'T1RIRVJLRVlPVEhFUktFWU9USEVSS0VZT1RIRVJLRVk='
        identities.replace(OLD, KEY, other, {OLD: other})
        with closing(sqlite3.connect(self.path)) as con:
            self.assertEqual([r['public_key'] for r in issue.rows(con) if r['wg_ip'] == OLD], [other])

    def test_address_of_a_deleted_gateway_is_free(self):
        gateway_address.choose(self.data, OLD, NEW)
        base.peer_removal.delete(self.data['interface'], OLD, KEY)
        self.assertEqual(issue.create(dict(self.data, default_gateway=''), {'label': 'n', 'wg_ip': NEW})['wg_ip'], NEW)

    def test_leftover_permission_does_not_stop_a_new_address(self):
        with closing(sqlite3.connect(self.path)) as con, con:
            con.execute('INSERT INTO gateway_peers(gateway_ip,client_ip) VALUES(?,?)', (OLD, '10.8.0.6'))
        self.assertEqual(issue.move(self.data, self.ip, self.key, '10.8.0.6')['wg_ip'], '10.8.0.6')

    def test_one_changed_key_does_not_stop_the_others(self):
        other = 'T1RIRVJLRVlPVEhFUktFWU9USEVSS0VZT1RIRVJLRVk='
        live = {OLD: other, '10.8.0.40': 'neu'}
        with patch.object(registry, 'DB', self.path), patch.object(registry, 'read_managed', lambda: (dict(live), 0)), patch.object(registry, 'wg_field', lambda name: {}):
            found = registry.apply()
        self.assertEqual((found['conflicts'], found['nodes_added']), ([OLD], 1))
        with closing(sqlite3.connect(self.path)) as con:
            self.assertEqual(con.execute('SELECT active FROM wg_peer_registry WHERE public_key=?', (KEY,)).fetchone()[0], 1)  # Until the administrator decides.


if __name__ == '__main__':
    unittest.main()
