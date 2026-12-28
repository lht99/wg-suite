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
import agent_backup
import agent_password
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
        for module in (agent_backup, agent_password, care, device_limit, diagnose, gateway_keys, identities, traffic, wake):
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

    def test_new_password_for_an_agent(self):
        """Made here, carried once in the list, and gone when the agent has it."""
        import hashlib
        import hmac
        import pairing_crypto
        reset = lambda: agent_password.reset(self.data, OLD, KEY)
        with self.assertRaisesRegex(Invalid, '114'):
            reset()
        self.gateway['version'] = '114'
        with self.assertRaises(Invalid):
            agent_password.reset(self.data, self.ip, self.key)  # A phone has no such page.
        agent_password._HEARD.clear()
        def order(now=time.time):
            with closing(sqlite3.connect(self.path)) as con:
                return agent_password.order(con, KEY, now)
        self.assertEqual(order(), {})
        with patch.dict(os.environ, WG_AGENT_REGISTRATION_KEY=SECRET):
            (made, name), sent = reset(), order()['password']
            secret = gateway_keys.own(KEY)
        self.assertEqual((sent['id'], secret), (made['id'], hmac.new(SECRET.encode(), ('wg-gateway:' + KEY).encode(), hashlib.sha256).hexdigest()))
        kept = json.loads(pairing_crypto.unwrap(secret, 'agent-password:' + sent['id'], sent['sealed']))
        self.assertEqual(settings._derive(made['password'], kept['salt']), kept['hash'])
        self.assertNotIn(made['password'].encode(), Path(self.path).read_bytes())
        self.assertEqual(order(lambda: time.time() + 700), {})
        self.assertEqual((agent_password.state(KEY, made['id']), agent_password.state(KEY, made['id'], lambda: time.time() + 700), agent_password.state(KEY, 'x')), ('waiting', 'late', 'replaced'))
        for wrong in (None, 5, '', 'x' * 40, 'other'):
            agent_password.heard(KEY, {'password': wrong, 'help': wrong, 'otp': False})
        self.assertEqual(agent_password.state(KEY, made['id']), 'waiting')
        agent_password.heard(KEY, {'password': made['id'], 'otp': False})
        self.assertEqual((agent_password.state(KEY, made['id']), order()), ('done', {}))

    def test_somebody_asks_at_the_agent(self):
        agent_password._HEARD.clear()
        self.gateway['version'] = '114'
        say = lambda key, wanted: agent_password.heard(key, {'password': '', 'help': wanted, 'otp': False})
        wanted = {'id': 'ab' * 8, 'code': '12345678'}

        def order():
            with closing(sqlite3.connect(self.path)) as con:
                return agent_password.order(con, KEY)
        waiting = lambda *a: [(w['wg_ip'], w['code']) for w in agent_password.waiting(self.data, *a)]
        for wrong in ({}, 5, dict(wanted, code='1'), dict(wanted, id='zz'), dict(wanted, code='<b>45678')):
            say(KEY, wrong)
        self.assertEqual(waiting(), [])
        with patch('builtins.print') as said:
            for _ in range(3):
                say(KEY, wanted)
        self.assertEqual((waiting(), said.call_count, waiting(lambda: time.time() + 4000)), ([(OLD, '12345678')], 1, []))
        say('unknown', wanted)
        self.assertEqual(waiting(), [(OLD, '12345678')])  # Only machines that are known here.
        agent_password.refuse(KEY)
        self.assertEqual((waiting(), order()), ([], {'help_refused': wanted['id']}))
        agent_password._HEARD.clear()  # The program starts again: still refused.
        say(KEY, wanted)
        self.assertEqual(waiting(), [])
        say(KEY, None)
        self.assertEqual(order(), {})
        say(KEY, dict(wanted, id='cd' * 8))
        self.assertEqual(waiting(), [(OLD, '12345678')])

    def test_codes_of_a_phone_on_every_agent(self):
        agent_password._HEARD.clear()
        state = lambda **more: (lambda p: (p['on'], [m['otp'] for m in p['machines'] if m['wg_ip'] == OLD]))(agent_password.pages(dict(self.data, **more)))
        self.assertEqual(state(), (False, [None]))
        for wrong in (None, {}, {'otp': 1}, {'otp': 'x'}):
            agent_password.heard(KEY, wrong)
        self.assertEqual(state(agent_otp='x'), (False, [None]))
        for on in (False, True, False):
            agent_password.heard(KEY, {'otp': on})
            self.assertEqual(state(agent_otp=True), (True, [on]))
        needed, off = (agent_password.choose(dict(self.data, agent_otp=True, agent_otp_off={'id': 'x'}), a)[0] for a in ('require', 'off'))
        policy = lambda data: agent_password.policy(data, KEY)
        self.assertEqual(policy(needed), {'need_otp': True})  # Those who have codes keep them.
        self.assertEqual((policy(off)['need_otp'], len(policy(off)['otp_off']['id'])), (False, 16))
        self.assertEqual(policy(agent_password.choose(off, 'free')[0]), {'need_otp': False})
        with self.assertRaises(Invalid):
            agent_password.choose(self.data, 'x')
        one = agent_password.choose(needed, 'reset', OLD, KEY)[0]
        self.assertEqual((policy(one)['need_otp'], policy(one)['otp_off'], 'otp_off' in agent_password.policy(one, 'another')), (True, one['agent_otp_resets'][KEY], False))
        late = dict(one, agent_otp_off={'id': 'y', 'at': one['agent_otp_resets'][KEY]['at'] + 5})
        self.assertEqual(policy(late)['otp_off']['id'], 'y')  # The later of the two.
        self.assertNotIn('agent_otp_resets', agent_password.choose(one, 'off')[0])
        with self.assertRaises(Invalid):
            agent_password.choose(self.data, 'reset', self.ip, self.key)  # A phone.

    def test_the_web_page_finds_the_registration_key(self):
        """It is another process than the one that agents talk to, and has the key only in the settings."""
        with patch.dict(os.environ, WG_AGENT_REGISTRATION_KEY=SECRET):
            right = gateway_keys.own(KEY), gateway_keys.client_key(KEY)
        with patch.dict(os.environ):
            os.environ.pop('WG_AGENT_REGISTRATION_KEY', None)
            with patch.object(gateway_keys.settings, 'read', lambda name: {'key': SECRET}):
                self.assertEqual((gateway_keys.own(KEY), gateway_keys.client_key(KEY)), right)
            with patch.object(gateway_keys.settings, 'read', lambda name: None), self.assertRaises(ValueError):
                gateway_keys.own(KEY)  # Never made from nothing.

    def test_copies_of_an_agent(self):
        """Kept encrypted, five at most, and given to the agent that runs or to a machine that takes its place."""
        import pairing_crypto
        agent_backup._HEARD.clear()
        content = {'private': 'secret-of-wireguard', 'manual_routes': [], 'log_days': 30, 'keepalive': 7}
        with patch.dict(os.environ, WG_AGENT_REGISTRATION_KEY=SECRET), patch.dict(reg._SESSIONS, {'t' * 40: (OLD, KEY, int(time.time()) + 100, SECRET)}, clear=True), patch.object(agent_backup, '_SESSIONS', reg._SESSIONS):
            number = iter(range(1, 99))

            def send(data, key=SECRET, **change):
                nonce = '%032x' % (next(number) + 10 ** 9)
                req = {'cmd': 'agent_backup_v1', 'gateway_ip': OLD, 'session_id': 't' * 40, 'timestamp': int(time.time()), 'nonce': nonce, 'sealed': pairing_crypto.wrap(key, 'agent-backup:' + nonce, json.dumps(data).encode()), **change}
                req['signature'] = reg.sign_request(req, reg.session_key(SECRET, 't' * 40))
                return agent_backup.receive(req)['status']
            copies = lambda: next(m for m in agent_backup.view(self.data) if m['wg_ip'] == OLD)['copies']
            self.assertEqual((send(content, 'another key'), send([]), send(content, sealed=5), send(content, sealed='zz.' + 'a' * 40000), send(content, session_id='no')), ('error',) * 5)
            self.assertEqual(copies(), [])
            self.assertEqual((send(content), send(content), len(copies())), ('ok', 'ok', 1))  # The same again only gets a new time.
            for n in range(8):
                send(dict(content, keepalive=n))
            self.assertEqual(len(copies()), agent_backup.KEEP)
            last = copies()[0]['id']
            self.assertEqual(agent_backup.opened(last), (KEY, dict(content, keepalive=7)))
            self.assertNotIn(b'secret-of-wireguard', Path(self.path).read_bytes())
            self.gateway['endpoint'] = ''
            with self.assertRaisesRegex(Invalid, 'mất kết nối'):
                agent_backup.send_back(self.data, last)
            with patch.object(issue, 'server', lambda data: {'public_key': 'VPS', 'endpoint': 'v:1'}):
                ip, tunnel, key = agent_backup.for_new_machine(self.data, last)
            self.assertEqual((ip, key, tunnel['restore'], tunnel['address'].split('/')[0]), (OLD, KEY, last, OLD))
            self.gateway['endpoint'] = '203.0.113.9:1'
            with self.assertRaisesRegex(Invalid, 'vẫn đang kết nối'):
                agent_backup.for_new_machine(self.data, last)
            for wrong in (999, None, 'x'):
                with self.assertRaises(Invalid):
                    agent_backup.send_back(self.data, wrong)
            agent_backup.send_back(self.data, last)
            with closing(sqlite3.connect(self.path)) as con:
                sent = agent_backup.order(con, KEY)['restore']
                self.assertEqual(agent_backup.order(con, KEY, lambda: time.time() + 700), {})
            kept = json.loads(pairing_crypto.unwrap(gateway_keys.own(KEY), 'agent-restore:' + sent['id'], sent['sealed']))
            self.assertEqual(kept, {'manual_routes': [], 'log_days': 30, 'keepalive': 7})  # Without the key.
            agent_backup.heard(KEY, 'other')
            agent_backup.heard(KEY, sent['id'])
            with closing(sqlite3.connect(self.path)) as con:
                self.assertEqual(agent_backup.order(con, KEY), {})
            self.assertEqual(next(m for m in agent_backup.view(self.data) if m['wg_ip'] == OLD)['state'], 'Đã khôi phục')
        with patch.dict(os.environ, WG_AGENT_REGISTRATION_KEY='y' * 40):
            with self.assertRaisesRegex(Invalid, 'khóa đăng ký'):
                agent_backup.opened(last)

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
            self.assertEqual(wake.order(con, KEY, lambda: time.time() + 61), {'wakes': [{'name': 'PC nhà', 'mac': 'aa:bb:cc:dd:ee:0f'}]})  # The order is over; its page still names the computer.
            self.assertEqual(wake.order(con, 'other'), {'wakes': []})
        said = {order['id']: ''}
        with patch.object(wake, 'reports', lambda: {OLD: said}):
            self.assertEqual(wake.view(self.data)['machines'][0]['state'], 'Đã gửi tín hiệu bật')
            said[order['id']] = 'x'
            self.assertEqual(wake.view(self.data)['machines'][0]['state'], 'LỖI: x')
        second = dict(add, name='PC 2', mac='aa:bb:cc:dd:ee:10')
        wake.change(self.data, second)
        other = next(m for m in wake.view(self.data)['machines'] if m['name'] == 'PC 2')
        for number in (row['id'], other['id'], row['id']):  # One after the other: nobody is forgotten, and pressing twice counts once.
            wake.change(self.data, {'action': 'send', 'id': number})
        found = gateway_manager.export_gateway(OLD)
        self.assertEqual([o['mac'] for o in found['wake_orders']], [other['mac'], row['mac']])
        self.assertEqual(found['wake'], found['wake_orders'][-1])
        with patch.object(wake, 'reports', lambda: {OLD: {found['wake_orders'][0]['id']: 'x', found['wake']['id']: ''}}):
            self.assertEqual({m['name']: m['state'] for m in wake.view(self.data)['machines']}, {'PC 2': 'LỖI: x', 'PC nhà': 'Đã gửi tín hiệu bật'})
        wake.change(self.data, {'action': 'remove', 'id': other['id']})  # Before the gateway heard of it.
        self.assertEqual([o['mac'] for o in gateway_manager.export_gateway(OLD)['wake_orders']], [row['mac']])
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
