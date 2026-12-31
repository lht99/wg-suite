"""A gateway gets another VPN address: ordered, taken over when its agent signs in there, or taken back. No WireGuard."""
from contextlib import closing
import json
import os
import sqlite3
import subprocess
import time
import unittest
from unittest.mock import patch

import test_peer_issue as base
from test_peer_issue import DATA, issue, peer_removal
import gateway_address as address
from modules import agent_registration as reg, agent_sync_ack, applied, gateway_db, gateway_manager
import peer_registry_apply_v2 as registry
import peer_registry_v2
import version
from settings import Invalid

SECRET, OLD, NEW = 'x' * 40, '10.8.0.3', '10.8.0.6'
KEY = 'TkFTS0VZTkFTS0VZTkFTS0VZTkFTS0VZTkFTS0VZTkE='


class AddressTests(unittest.TestCase):
    output, rows = base.IssueTests.output, base.IssueTests.rows

    def setUp(self):
        base.IssueTests.setUp(self)
        self.data = dict(DATA, default_gateway=OLD, gateway_dns={OLD: OLD, '10.8.0.9': '9.9.9.9'})
        connect = lambda: sqlite3.connect(self.path)
        self.wg.clear()
        self.move, self.role = None, {}
        for item in (patch.object(address, 'db', connect), patch.object(address, 'db_readonly', connect), patch.object(gateway_manager, 'db_readonly', connect), patch.object(reg, 'db', connect),
                     patch.object(applied, 'db', connect), patch.object(applied, 'db_readonly', connect), patch.object(peer_registry_v2, 'db_readonly', connect),
                     patch.object(address.settings, 'read', lambda name: self.data if name == 'settings.json' else None),
                     patch.object(address, 'reports', lambda: {OLD: {'order': '', 'problem': ''}}), patch.object(address.mover, 'instruction', lambda *a: self.move), patch.object(address.mover, 'role', lambda side: self.role if self.role.get('role') == side else {}),
                     patch.object(reg, 'WG_NETWORK', issue.ipaddress.ip_network(DATA['network'])), patch.dict(os.environ, WG_AGENT_REGISTRATION_KEY=SECRET)):
            item.start()
            self.addCleanup(item.stop)
        issue.issue(self.data, KEY, 'agent', 'nhà', OLD)
        with closing(connect()) as con, con:
            con.execute("INSERT INTO gateways(wg_ip,role,public_key,updated) VALUES(?,'gateway',?,1)", (OLD, KEY))
            con.execute('INSERT INTO wg_peer_registry(public_key,wg_ip,active,last_seen) VALUES(?,?,1,1)', (KEY, OLD))
        self.gateway = {'wg_ip': OLD, 'public_key': KEY, 'label': 'nhà', 'endpoint': '203.0.113.9:40001', 'machine': 'NAS', 'relay': False}
        item = patch.object(issue, 'gateways', lambda data: [self.gateway])
        item.start()
        self.addCleanup(item.stop)
        self.device = issue.create(self.data, {'label': 'a', 'gateway': OLD, 'dns': OLD})
        self.key = next(r['public_key'] for r in self.rows() if r['kind'] == 'client')

    def register(self, ip, agent_version=None):
        request = {'cmd': 'agent_register_v2', 'wg_ip': ip, 'public_key': KEY, 'role': 'gateway', 'peers': [], 'timestamp': int(time.time()), 'nonce': os.urandom(16).hex()}
        if agent_version:
            request['agent_version'] = agent_version
        return reg.agent_register(dict(request, signature=reg.sign_request(request, SECRET)))

    def test_update_channel_in_signed_registration(self):
        with patch('version.VERSION', 'beta138.3'):
            self.assertEqual(self.register(OLD, 'beta138.2-win')['controller_version'], 'beta138.3')
            self.assertEqual(self.register(OLD, '137-win')['controller_version'], version.BETA_BASE)
            self.assertEqual(self.register(OLD)['controller_version'], version.BETA_BASE)

    def everything(self):
        with closing(sqlite3.connect(self.path)) as con:
            return {t: con.execute('SELECT * FROM ' + t).fetchall() for t in peer_removal.tables(con) - {'sqlite_sequence', 'admin_api_audit', 'gateway_addresses', 'left_addresses'}}

    def state(self):
        with closing(sqlite3.connect(self.path)) as con:
            return gateway_db.address_orders(con)[KEY]

    def test_whole_change(self):
        self.assertEqual(self.register(OLD)['status'], 'ok')
        session = next(t for t, s in reg._SESSIONS.items() if s[1] == KEY)
        self.assertEqual(address.choose(self.data, OLD, NEW), NEW)
        self.assertEqual((self.wg[KEY], address.view(self.data)), ('10.8.0.3/32,10.8.0.6/32', {OLD: {'why': '', 'waiting': NEW, 'problem': ''}}))
        order = gateway_manager.export_gateway(OLD)['address']
        self.assertEqual((order['ip'], address.choose(self.data, OLD, NEW), gateway_manager.export_gateway(OLD)['address']), (NEW, NEW, order))
        with self.assertRaises(Invalid):  # Nobody else gets it meanwhile.
            issue.create(self.data, {'label': 'b', 'wg_ip': NEW})
        with patch.object(peer_registry_v2, 'wg_field', lambda name: dict(self.wg) if name == 'allowed-ips' else {}), patch.object(peer_registry_v2, 'NETWORK', reg.WG_NETWORK), \
                patch.object(peer_registry_v2.base64, 'b64decode', lambda *a, **k: b'x' * 32):
            self.assertEqual(peer_registry_v2.read_live()[0], {OLD: KEY, self.device['wg_ip']: self.key})  # Still the gateway it was.
            answer = self.register(NEW)
            self.assertEqual((answer['status'], answer.get('gateway')), ('ok', NEW), answer)
            self.assertEqual(peer_registry_v2.read_live()[0], {NEW: KEY, self.device['wg_ip']: self.key})
        self.assertNotIn(session, reg._SESSIONS)
        self.assertEqual(self.wg[KEY], NEW + '/32')
        left = {t: rows for t, rows in self.everything().items() if OLD in repr(rows)}
        self.assertEqual(left, {})
        export = gateway_manager.export_gateway(NEW)
        self.assertEqual([(p['wg_ip'], p['through']) for p in export['peers']], [(self.device['wg_ip'], '0.0.0.0/0')])
        self.assertNotIn('address', export)
        self.assertEqual(self.register(OLD)['status'], 'error')
        self.assertEqual(self.register(NEW)['status'], 'ok')
        self.gateway['wg_ip'] = NEW
        self.assertEqual(issue.default_gateway(self.data, [dict(self.gateway, wg_ip='10.8.0.2'), self.gateway]), NEW)  # Before settings.json is written.
        shown = issue.show(self.data, self.device['wg_ip'], self.key)
        self.assertEqual((shown['settings']['gateway'], shown['settings']['dns']), (NEW, NEW))
        self.assertNotIn(OLD, shown['config'])
        address.settle(lambda: self.data, lambda data: setattr(self, 'data', data))
        self.assertEqual((self.data['default_gateway'], self.data['gateway_dns'], self.state()['state']), (NEW, {NEW: NEW, '10.8.0.9': '9.9.9.9'}, 'settled'))

    def test_agent_came_back(self):
        before = self.everything()
        address.choose(self.data, OLD, NEW)
        said = {'order': self.state()['id'], 'problem': 'không {tới} được'}
        address.refused(OLD, KEY, dict(said, order='b' * 16))
        self.assertEqual(self.state()['state'], 'waiting')
        address.refused(OLD, KEY, said)
        self.assertEqual((self.wg[KEY], self.everything(), address.view(self.data)[OLD]), (OLD + '/32', before, {'why': '', 'waiting': '', 'problem': said['problem']}))
        self.assertEqual(self.register(NEW)['status'], 'error')
        self.assertNotIn('address', gateway_manager.export_gateway(OLD))

    def test_on_a_vps_that_took_over_from_another(self):
        for stage, wanted in (('running', '10.8.0.5'), ('done', NEW)):
            self.role, self.move = {'role': 'new', 'stage': stage}, {'moved_here': 'x'}
            self.assertEqual(address.choose(self.data, OLD, wanted), wanted)
        self.role = {'role': 'old', 'stage': 'offered'}  # Only a code was made, nothing moves yet.
        self.assertEqual(address.choose(self.data, OLD, '10.8.0.5'), '10.8.0.5')

    def test_machine_that_was_added_elsewhere(self):
        with closing(sqlite3.connect(self.path)) as con, con:
            con.execute('DELETE FROM issued_peers WHERE public_key=?', (KEY,))
        address.choose(self.data, OLD, NEW)
        self.assertEqual(self.register(NEW)['status'], 'ok')
        self.wg[KEY] = OLD + '/32 192.168.5.0/24'  # Started again from a file that is not ours.
        issue.keep(DATA['interface'], reg.WG_NETWORK)
        self.assertEqual(self.wg[KEY], '10.8.0.6/32,192.168.5.0/24')

    def test_says_why_not(self):
        for version, reported, said in (('113', {}, 'chưa báo về'), ('113-win', {OLD: None}, 'không do agent tạo')):
            self.gateway['version'] = version
            with patch.object(address, 'reports', lambda: reported):
                self.assertIn(said, address.view(self.data)[OLD]['why'])

    def test_taken_back_and_replaced(self):
        address.choose(self.data, OLD, NEW)
        address.choose(self.data, OLD, '10.8.0.5')
        self.assertEqual(self.wg[KEY], '10.8.0.3/32,10.8.0.5/32')
        address.choose(self.data, OLD, OLD)
        self.assertEqual((self.wg[KEY], address.view(self.data)[OLD]), (OLD + '/32', {'why': '', 'waiting': '', 'problem': ''}))
        self.assertEqual(self.register('10.8.0.5')['status'], 'error')

    def test_other_networks_of_the_machine_stay(self):
        self.wg[KEY] = '10.8.0.3/32 192.168.5.0/24'
        address.choose(self.data, OLD, NEW)
        self.register(NEW)
        self.assertEqual(self.wg[KEY], '192.168.5.0/24,10.8.0.6/32')

    def test_refused_orders_change_nothing(self):
        before = self.everything()
        for ip, wanted in ((OLD, self.device['wg_ip']), (OLD, DATA['address']), (OLD, '10.9.0.1'), (OLD, 'x'), (OLD, ''), ('10.8.0.4', NEW)):
            with self.assertRaises(Invalid):
                address.choose(self.data, ip, wanted)
        with patch.object(address, 'reports', dict), self.assertRaises(Invalid):
            address.choose(self.data, OLD, NEW)
        for stage in ('approved', 'finished'):
            self.role = {'role': 'old', 'stage': stage}
            with self.assertRaises(Invalid):
                address.choose(self.data, OLD, NEW)
        self.role = {}
        self.broken = True
        with self.assertRaises(subprocess.CalledProcessError):
            address.choose(self.data, OLD, NEW)
        self.assertEqual((self.everything(), self.wg[KEY]), (before, OLD + '/32'))

    def test_wireguard_fails_while_changing(self):
        address.choose(self.data, OLD, NEW)
        before, self.broken = self.everything(), True
        with self.assertRaises(subprocess.CalledProcessError):
            self.register(NEW)
        self.assertEqual((self.everything(), self.state()['state']), (before, 'waiting'))
        self.broken = False
        self.assertEqual(self.register(NEW)['status'], 'ok')

    def test_interface_was_started_again(self):
        address.choose(self.data, OLD, NEW)
        del self.wg[KEY]
        issue.keep(DATA['interface'], reg.WG_NETWORK)
        self.assertEqual(self.wg[KEY], '10.8.0.3/32,10.8.0.6/32')


if __name__ == '__main__':
    unittest.main()
