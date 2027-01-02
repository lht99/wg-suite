from contextlib import closing
import ipaddress
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from modules import gateway_db
import peer_issue as issue
import peer_removal
import peer_share
from settings import Invalid
from wg_tunnel import new_key, public_key

DATA = {'interface': 'wg0', 'network': '10.8.0.0/29', 'address': '10.8.0.1', 'public_host': 'vpn.example', 'port': 9001}
NET = ipaddress.ip_network(DATA['network'])


class IssueTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'gateway.db'
        gateway_db.init_db(self.path)
        self.wg, self.broken = {'DASH': '10.8.0.2/32'}, False
        connect = lambda: sqlite3.connect(self.path)
        for item in (patch.object(issue, 'db', connect), patch.object(peer_removal, 'db', connect), patch.object(peer_share, 'db', connect), patch.object(peer_share, 'db_readonly', connect), patch.object(issue, 'db_readonly', connect),
                     patch.object(issue.host, 'output', self.output),
                     patch.object(issue.host, 'interfaces', return_value=[{'interface': 'wg0', 'udp_port': 51820, 'public_key': 'VPS'}])):
            item.start()
            self.addCleanup(item.stop)

    def output(self, *cmd):
        if cmd[1] == 'show' and cmd[3] == 'endpoints':
            return 'NASKEY\t203.0.113.9:40001\nCOLD\t(none)\n'
        if cmd[1] == 'show' and cmd[3] == 'latest-handshakes':
            return 'NASKEY\t%d\nCOLD\t0\n' % (time.time() - 20)
        if cmd[1] == 'show' and cmd[3] == 'peers':
            return '\n'.join(self.wg)
        if cmd[1] == 'show':
            return ''.join('%s\t%s\n' % item for item in self.wg.items())
        if self.broken:
            raise subprocess.CalledProcessError(1, cmd)
        if cmd[-1] == 'remove':
            self.wg.pop(cmd[4], None)
        else:
            self.wg[cmd[4]] = cmd[-1]
        return ''

    def rows(self):
        with closing(sqlite3.connect(self.path)) as con:
            return issue.rows(con)

    def test_client(self):
        answer = issue.create(DATA, {'label': 'Điện thoại', 'dns': '1.1.1.1'})
        self.assertEqual(answer['wg_ip'], '10.8.0.3')  # .1 is the VPS, .2 belongs to WGDashboard.
        private = answer['config'].split('PrivateKey = ')[1].split('\n')[0]
        self.assertEqual(self.wg[public_key(private)], '10.8.0.3/32')
        for line in ('Address = 10.8.0.3/32', 'DNS = 1.1.1.1, 8.8.8.8', 'PublicKey = VPS', 'Endpoint = vpn.example:51820', 'AllowedIPs = 10.8.0.0/29'):
            self.assertIn(line + '\n', answer['config'])
        self.assertGreater(answer['qr']['side'], 40)
        self.assertEqual(issue.listed()[0]['label'], 'Điện thoại')

    def nas(self):
        with closing(sqlite3.connect(self.path)) as con, con:
            for ip, key in (('10.8.0.3', 'NASKEY'), ('10.8.0.4', 'COLD')):
                con.execute("INSERT INTO gateways(wg_ip,role,public_key) VALUES(?,'gateway',?)", (ip, key))
                con.execute('INSERT INTO wg_peer_registry(public_key,wg_ip,active,last_seen) VALUES(?,?,1,1)', (key, ip))
            con.execute("CREATE TABLE admin_gateway_roles(wg_ip TEXT PRIMARY KEY, public_key TEXT NOT NULL, role TEXT NOT NULL)")
            con.execute("INSERT INTO admin_gateway_roles VALUES('10.8.0.3','NASKEY','gateway')")  # No automatic grants.

    def test_client_with_nas(self):
        self.nas()
        self.assertEqual([(g['wg_ip'], g['endpoint']) for g in issue.gateways(DATA)], [('10.8.0.3', '203.0.113.9:40001'), ('10.8.0.4', '')])
        answer = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3', 'gateways': []})
        vps, nas = answer['config'].split('[Peer]\n')[1:]
        self.assertIn('AllowedIPs = 10.8.0.0/29\n', vps)
        self.assertEqual(nas, 'PublicKey = NASKEY\nEndpoint = 203.0.113.9:40001\nAllowedIPs = 10.8.0.3/32, 0.0.0.0/0\nPersistentKeepalive = 2\n')
        self.assertIn('PersistentKeepalive = 25\n', vps)
        self.assertIn('DNS = 1.1.1.1, 8.8.8.8\n', answer['config'])
        self.assertGreater(answer['qr']['side'], 40)
        from modules import gateway_manager
        with patch.object(gateway_manager, 'db_readonly', lambda: sqlite3.connect(self.path)):
            self.assertEqual([p['wg_ip'] for p in gateway_manager.export_gateway('10.8.0.3')['peers']], [answer['wg_ip']])
            self.assertEqual(gateway_manager.export_gateway('10.8.0.4')['peers'], [])

    def test_failover_permission_rides_on_the_client_config(self):
        self.nas()
        on = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3', 'gateways': [], 'failover': True})
        off = issue.create(DATA, {'label': 'b', 'gateway': '10.8.0.3', 'gateways': []})
        self.assertTrue(issue.for_machine(DATA, on['wg_ip'], on['public_key'])['failover'])
        self.assertFalse(issue.for_machine(DATA, off['wg_ip'], off['public_key'])['failover'])
        self.assertEqual({r['label']: r['failover'] for r in issue.listed()}, {'a': True, 'b': False})

    def test_backup_exit_requires_explicit_permission_and_membership(self):
        self.nas()
        active = issue.gateways(DATA)
        active[1]['endpoint'] = '198.51.100.8:51820'
        with patch.object(issue, 'gateways', return_value=active):
            form = {'label': 'a', 'gateway': '10.8.0.3', 'gateways': ['10.8.0.4'], 'failover': True}
            plain = issue.create(DATA, form)
            self.assertEqual(issue.for_machine(DATA, plain['wg_ip'], plain['public_key'])['backup_exits'], [])
            granted = issue.create(DATA, dict(form, backup_exits=['10.8.0.4']))
            self.assertEqual(issue.for_machine(DATA, granted['wg_ip'], granted['public_key'])['backup_exits'], ['10.8.0.4'])
            qr_peers = granted['config'].split('[Peer]')[1:]
            self.assertTrue(any('PublicKey = NASKEY' in p and '0.0.0.0/0' in p for p in qr_peers))
            self.assertTrue(any('PublicKey = COLD' in p and '0.0.0.0/0' not in p for p in qr_peers))
            with self.assertRaises(Invalid):
                issue.create(DATA, dict(form, gateways=[], backup_exits=['10.8.0.4']))
            with self.assertRaises(Invalid):
                issue.create(DATA, dict(form, backup_exits=['10.8.0.3']))

    def test_internet_via_vps_moves_the_default_route_off_the_gateway(self):
        self.nas()
        on = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3', 'gateways': [], 'via_vps': True})
        off = issue.create(DATA, {'label': 'b', 'gateway': '10.8.0.3', 'gateways': []})
        peers = issue.for_machine(DATA, on['wg_ip'], on['public_key'])['peers']
        vps = next(p for p in peers if p['wg_ip'] == DATA['address'])
        gw = next(p for p in peers if p['wg_ip'] == '10.8.0.3')
        self.assertIn('0.0.0.0/0', vps['allowed_ips'])  # the Internet goes through the VPS
        self.assertNotIn('0.0.0.0/0', gw['allowed_ips'])  # and not through the gateway
        off_gw = next(p for p in issue.for_machine(DATA, off['wg_ip'], off['public_key'])['peers'] if p['wg_ip'] == '10.8.0.3')
        self.assertIn('0.0.0.0/0', off_gw['allowed_ips'])  # without the flag it stays on the gateway
        self.assertEqual({r['label']: r['via_vps'] for r in issue.listed()}, {'a': True, 'b': False})

    def test_a_shorter_code_with_some_of_the_gateways(self):
        self.nas()
        with closing(sqlite3.connect(self.path)) as con, con:
            con.execute("INSERT INTO admin_gateway_roles VALUES('10.8.0.4','COLD','gateway')")
        listed = [dict(g, endpoint=g['endpoint'] or '203.0.113.8:1') for g in issue.gateways(DATA)]
        with patch.object(issue, 'gateways', lambda data: listed):
            answer = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3', 'gateways': ['10.8.0.3', '10.8.0.4']})
            ip, key = answer['wg_ip'], answer['public_key']
            self.assertEqual([(c['wg_ip'], c['needed'], c['taken']) for c in answer['choices']], [('10.8.0.3', True, True), ('10.8.0.4', False, True)])
            short = issue.show(DATA, ip, key, set())  # The one for the Internet always stays.
            self.assertEqual(([g['wg_ip'] for g in short['gateways']], [c['taken'] for c in short['choices']]), (['10.8.0.3'], [True, False]))
            self.assertNotIn('COLD', short['config'])
            self.assertEqual(short['settings'], answer['settings'])  # Nothing was saved, no permission lost.
            self.assertEqual(issue.show(DATA, ip, key)['config'], answer['config'])

    def test_a_device_may_have_its_own_port(self):
        answer = issue.create(DATA, {'label': 'a'})
        self.assertNotIn('ListenPort', answer['config'])
        key = issue.listed()[0]['public_key']
        answer = issue.change(DATA, answer['wg_ip'], key, {'label': 'a', 'listen': '52001'})
        self.assertIn('/32\nListenPort = 52001\n', answer['config'])
        self.assertEqual(issue.show(DATA, answer['wg_ip'], key)['settings']['listen'], 52001)
        for bad in ('80', '70000', 'x'):
            with self.assertRaises(Invalid):
                issue.create(DATA, {'label': 'b', 'listen': bad})

    def test_one_look_for_a_whole_answer(self):
        calls = []
        with patch.object(issue, '_gateways', lambda data: calls.append(1) or [{'label': 'NAS'}]):
            with issue.one_look():
                issue.gateways(DATA)[0]['label'] = 'changed'  # Nobody else sees that.
                self.assertEqual((issue.gateways(DATA), len(calls)), ([{'label': 'NAS'}], 1))
            issue.gateways(DATA)
            self.assertEqual(len(calls), 2)

    def test_port_of_a_gateway_is_ordered_here(self):
        import gateway_port
        from modules import gateway_manager
        self.nas()
        with patch.object(gateway_port, 'reports', lambda: {'10.8.0.3': {'port': 51820, 'order': '', 'problem': ''}}):
            data, port = gateway_port.choose(DATA, '10.8.0.3', '52000')
            self.assertEqual((port, gateway_port.view(data)), (52000, {'ports': {'10.8.0.3': {'port': 51820, 'waiting': 52000, 'problem': ''}}}))
            for ip, wanted in (('10.8.0.4', 52000), ('10.8.0.9', 52000), ('10.8.0.3', 80), ('10.8.0.3', '')):  # 10.8.0.4 has an older agent.
                with self.assertRaises(Invalid):
                    gateway_port.choose(DATA, ip, wanted)
        order = data['udp_orders']['NASKEY']
        with patch.object(gateway_port, 'reports', lambda: {'10.8.0.3': {'port': 51820, 'order': order['id'], 'problem': 'bận'}}):
            self.assertEqual(gateway_port.view(data)['ports']['10.8.0.3'], {'port': 51820, 'waiting': 0, 'problem': 'bận'})
        with patch.object(gateway_manager, 'db_readonly', lambda: sqlite3.connect(self.path)), patch.object(gateway_port.settings, 'read', lambda name: data):
            self.assertEqual(gateway_manager.export_gateway('10.8.0.3')['udp'], order)
            self.assertNotIn('udp', gateway_manager.export_gateway('10.8.0.4'))

    def test_private_dns_is_routed_through_the_nas(self):
        self.nas()
        answer = issue.create(DATA, {'label': 'b', 'gateway': '10.8.0.3', 'gateway_allowed': '192.168.5.0/24', 'dns': '192.168.7.7'})
        self.assertIn('AllowedIPs = 10.8.0.3/32, 192.168.5.0/24, 192.168.7.7/32\n', answer['config'])
        with self.assertRaisesRegex(Invalid, 'DNS'):
            issue.create(DATA, {'label': 'c', 'dns': '192.168.7.7'})

    def test_open_again_with_current_addresses(self):
        self.nas()
        first = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3', 'dns': '9.9.9.9'})
        key = issue.listed()[0]['public_key']
        self.assertEqual(issue.show(DATA, first['wg_ip'], key), first)
        self.assertTrue(issue.listed()[0]['config'])
        moved = [dict(g, endpoint='203.0.113.9:50002') for g in issue.gateways(DATA)]
        with patch.object(issue, 'gateways', return_value=moved):
            self.assertIn('Endpoint = 203.0.113.9:50002\n', issue.show(DATA, first['wg_ip'], key)['config'])
        with patch.object(issue, 'gateways', return_value=[dict(g, endpoint='') for g in moved]):  # NAS offline: last known.
            self.assertIn('Endpoint = 203.0.113.9:40001\n', issue.show(DATA, first['wg_ip'], key)['config'])
        issue.issue(DATA, 'OLD', 'client')  # Made by an earlier version.
        for ip, wrong in ((first['wg_ip'], 'OLD'), ('10.8.0.6', 'OLD')):
            with self.assertRaises(Invalid):
                issue.show(DATA, ip, wrong)
        peer_removal.delete('wg0', first['wg_ip'], key)
        with self.assertRaises(Invalid):
            issue.show(DATA, first['wg_ip'], key)

    def test_only_records_without_a_peer_are_offered_for_cleaning(self):
        issue.issue(DATA, 'NEW', 'client')
        with closing(sqlite3.connect(self.path)) as con, con:
            for ip, key, active in (('10.8.0.2', 'DASH', 0), ('10.8.0.3', 'NEW', 0), ('10.8.0.5', 'GONE', 0), ('10.8.0.6', 'LIVE', 1)):
                con.execute('INSERT INTO wg_peer_registry(public_key,wg_ip,active,last_seen) VALUES(?,?,?,1)', (key, ip, active))
        self.assertEqual(peer_removal.gone('wg0'), [('10.8.0.5', 'GONE')])

    def test_every_other_device_through_the_main_gateway(self):
        self.nas()
        both = issue.gateways(DATA) + [{'wg_ip': '10.8.0.5', 'public_key': 'PC', 'label': 'PC', 'endpoint': '203.0.113.9:7', 'version': '', 'machine': 'Windows', 'relay': False}]
        form = {'label': 'laptop', 'gateway': '10.8.0.3', 'gateway_allowed': '0.0.0.0/0', 'relay': True}
        with patch.object(issue, 'gateways', return_value=both), patch.object(issue, 'members', lambda ip, key, active: active):
            both[0]['relay'] = False
            plain = issue.create(DATA, form)
            self.assertIn('AllowedIPs = 10.8.0.5/32\n', plain['config'])  # The agent does not do it yet: as before.
            self.assertIn('AllowedIPs = 10.8.0.0/29\n', plain['config'])
            both[0]['relay'] = True
            answer = issue.show(DATA, plain['wg_ip'], issue.listed()[0]['public_key'])
        self.assertIn('AllowedIPs = 10.8.0.1/32\n', answer['config'])
        self.assertIn('AllowedIPs = 10.8.0.3/32, 0.0.0.0/0, 10.8.0.0/29\n', answer['config'])
        self.assertEqual(answer['config'].count('[Peer]'), 2)
        self.assertEqual((answer['settings']['relay'], answer['settings']['allowed'], answer['settings']['through']), (True, '10.8.0.0/29', '0.0.0.0/0'))  # The form shows what was chosen.

    def test_change(self):
        self.nas()
        first = issue.create(DATA, {'label': 'a', 'gateways': []})
        key = issue.listed()[0]['public_key']
        self.assertEqual(first['settings'], {'gateways': [], 'gateway': '', 'dns': '', 'relay': False, 'failover': False, 'backup_exits': [], 'via_vps': False, 'listen': 0, 'allowed': '10.8.0.0/29', 'through': ''})
        form = {'label': 'b', 'new_ip': '10.8.0.6', 'dns': '192.168.7.7', 'gateway': '10.8.0.3', 'gateway_allowed': '192.168.5.0/24'}
        answer = issue.change(DATA, first['wg_ip'], key, form)
        private = lambda a: a['config'].split('PrivateKey = ')[1].split('\n')[0]
        self.assertEqual((answer['wg_ip'], answer['label'], private(answer)), ('10.8.0.6', 'b', private(first)))
        self.assertEqual(self.wg[key], '10.8.0.6/32')
        self.assertIn('AllowedIPs = 10.8.0.3/32, 192.168.5.0/24, 192.168.7.7/32\n', answer['config'])
        self.assertEqual(answer['settings'], {'gateways': ['10.8.0.3'], 'gateway': '10.8.0.3', 'dns': '192.168.7.7', 'relay': False, 'failover': False, 'backup_exits': [], 'via_vps': False, 'listen': 0, 'allowed': '10.8.0.0/29', 'through': '192.168.5.0/24'})
        self.assertEqual(issue.show(DATA, '10.8.0.6', key), answer)
        from modules import gateway_manager
        with patch.object(gateway_manager, 'db_readonly', lambda: sqlite3.connect(self.path)):
            self.assertEqual([(p['wg_ip'], p['allowed_ips']) for p in gateway_manager.export_gateway('10.8.0.3')['peers']], [('10.8.0.6', '10.8.0.6/32')])
        with closing(sqlite3.connect(self.path)) as con:
            left = [t for t in peer_removal.tables(con) - {'sqlite_sequence', 'left_addresses'} if any(first['wg_ip'] in map(str, r) for r in con.execute('SELECT * FROM ' + t))]
        self.assertEqual(left, [])
        with patch.object(issue, 'gateways', return_value=[dict(g, endpoint='') for g in issue.gateways(DATA)]):  # NAS offline.
            issue.change(DATA, '10.8.0.6', key, dict(form, new_ip='10.8.0.6', dns='9.9.9.9'))
        self.assertEqual(issue.show(DATA, '10.8.0.6', key)['settings']['dns'], '9.9.9.9')

    def test_move_any_device(self):
        self.nas()
        made = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3'})
        key = issue.listed()[0]['public_key']
        self.assertEqual(issue.move(DATA, made['wg_ip'], key, '10.8.0.6'), {'wg_ip': '10.8.0.6', 'managed': False, 'config': True})
        after = issue.show(DATA, '10.8.0.6', key)
        self.assertEqual((after['settings'], after['label'], self.wg[key]), (made['settings'], 'a', '10.8.0.6/32'))
        with closing(sqlite3.connect(self.path)) as con, con:  # One that was made elsewhere, with a network behind it.
            con.execute("INSERT INTO gateways(wg_ip,role,public_key,updated) VALUES('10.8.0.2','client','DASH',1)")
            con.execute("INSERT INTO wg_peer_registry(public_key,wg_ip,active,last_seen) VALUES('DASH','10.8.0.2',1,1)")
            con.execute("INSERT INTO gateway_peers(gateway_ip,client_ip,enabled,updated,allowed_ips) VALUES('10.8.0.3','10.8.0.2',1,1,'10.8.0.2/32,192.168.9.0/24')")
        self.wg['DASH'] = '10.8.0.2/32 192.168.9.0/24'
        free = made['wg_ip']
        self.assertEqual(issue.move(DATA, '10.8.0.2', 'DASH', free), {'wg_ip': free, 'managed': False, 'config': False})
        self.assertEqual(self.wg['DASH'], free + '/32,192.168.9.0/24')
        with closing(sqlite3.connect(self.path)) as con:
            self.assertEqual(con.execute("SELECT client_ip,allowed_ips FROM gateway_peers WHERE client_ip=?", (free,)).fetchall(), [(free, free + '/32,192.168.9.0/24')])
        self.wg['DASH'] = '10.8.0.2/32'  # Its own file still says so when the interface starts again.
        issue.keep('wg0', issue.ipaddress.ip_network(DATA['network']))
        self.assertEqual(self.wg['DASH'], free + '/32')
        self.wg['DASH'] = '10.8.0.7/32'  # Somebody chose another one there: not undone here.
        issue.keep('wg0', issue.ipaddress.ip_network(DATA['network']))
        self.assertEqual(self.wg['DASH'], '10.8.0.7/32')
        self.wg['DASH'] = free + '/32'
        issue.pause(DATA, '10.8.0.6', key, True)
        issue.move(DATA, '10.8.0.6', key, '10.8.0.2')
        self.assertNotIn(key, self.wg)  # Still locked.
        issue.pause(DATA, '10.8.0.2', key, False)
        self.assertEqual(self.wg[key], '10.8.0.2/32')
        for ip, who, wanted in (('10.8.0.2', key, free), ('10.8.0.2', key, ''), ('10.8.0.2', key, 'x'), ('10.8.0.3', 'NASKEY', '10.8.0.6'), ('10.8.0.6', 'nobody', '10.8.0.7'), ('10.8.0.2', 'DASH', '10.8.0.2')):
            with self.assertRaises(Invalid):
                issue.move(DATA, ip, who, wanted)

    def test_change_refused_leaves_everything(self):
        self.nas()
        first = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3'})
        key = issue.listed()[0]['public_key']
        for form in ({'new_ip': '10.8.0.2'}, {'new_ip': '10.9.0.2'}, {'new_ip': 'x'}, {'dns': 'x'}, {'label': 'x' * 61}, {'gateway': '10.8.0.4'}):
            with self.assertRaises(Invalid):
                issue.change(DATA, first['wg_ip'], key, dict({'label': 'b', 'gateway': '10.8.0.3'}, **form))
        self.broken = True
        with self.assertRaises(subprocess.CalledProcessError):
            issue.change(DATA, first['wg_ip'], key, {'label': 'b', 'new_ip': '10.8.0.6'})
        self.broken = False
        self.assertEqual(issue.show(DATA, first['wg_ip'], key), first)
        with self.assertRaises(Invalid):
            issue.change(DATA, first['wg_ip'], 'DASH', {'label': 'b'})

    def test_pause(self):
        self.nas()
        first = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3'})
        ip, key = first['wg_ip'], issue.listed()[0]['public_key']
        issue.pause(DATA, ip, key, True)
        issue.keep('wg0', NET)  # Must not bring it back.
        self.assertNotIn(key, self.wg)
        self.assertTrue(issue.listed()[0]['paused'])
        from modules import gateway_manager
        with patch.object(gateway_manager, 'db_readonly', lambda: sqlite3.connect(self.path)):
            self.assertEqual(gateway_manager.export_gateway('10.8.0.3')['peers'], [])
        moved = issue.change(DATA, ip, key, {'label': 'a', 'new_ip': '10.8.0.6', 'gateway': '10.8.0.3'})
        self.assertNotIn(key, self.wg)
        issue.pause(DATA, moved['wg_ip'], key, False)
        self.assertEqual((self.wg[key], issue.listed()[0]['paused']), ('10.8.0.6/32', False))
        issue.issue(DATA, 'AGENT', 'agent')
        for ip, wrong in (('10.8.0.2', 'DASH'), (self.rows()[0]['wg_ip'], 'AGENT')):
            with self.assertRaises(Invalid):
                issue.pause(DATA, ip, wrong, True)

    def test_traffic(self):
        fields = {'latest-handshakes': 'A\t100\nB\t0\n', 'transfer': 'A\t5\t7\nB\t0\t0\n', 'endpoints': 'A\t1.2.3.4:5\nB\t(none)\n'}
        with patch.object(issue.host, 'output', lambda *cmd: fields[cmd[3]]):
            self.assertEqual(issue.traffic('wg0'), {'A': {'handshake': 100, 'received': 5, 'sent': 7, 'endpoint': '1.2.3.4:5'},
                                                    'B': {'handshake': 0, 'received': 0, 'sent': 0, 'endpoint': ''}})

    def test_share(self):
        first = issue.create(DATA, {'label': 'a'})
        ip, key = first['wg_ip'], issue.listed()[0]['public_key']
        token, _ = peer_share.create(ip, key, 24, True)
        self.assertNotIn(token.encode(), self.path.read_bytes())
        self.assertNotIn('config', peer_share.read(DATA, token, False))  # Looking does not use it up.
        opened = peer_share.read(DATA, token, True)
        self.assertEqual((opened['config'], 'settings' in opened), (first['config'], False))
        refused = [token, '', None, 'x' * 43, token + 'x', 'é' * 43]
        again, _ = peer_share.create(ip, key, 1, False)
        newer, _ = peer_share.create(ip, key, 1, False)  # Replaces the one before.
        refused.append(again)
        for _ in range(2):
            self.assertEqual(peer_share.read(DATA, newer, True)['wg_ip'], ip)
        self.assertEqual(list(peer_share.active()), [key])
        for value in refused:
            with self.assertRaises(Invalid):
                peer_share.read(DATA, value, True)
        with patch.object(peer_share.time, 'time', return_value=time.time() + 3700), self.assertRaises(Invalid):
            peer_share.read(DATA, newer, True)
        issue.pause(DATA, ip, key, True)
        with self.assertRaises(Invalid):
            peer_share.read(DATA, newer, True)
        issue.pause(DATA, ip, key, False)
        peer_share.revoke(key)
        with self.assertRaises(Invalid):
            peer_share.read(DATA, newer, True)
        newest, _ = peer_share.create(ip, key, 1, False)
        peer_removal.delete('wg0', ip, key)
        with self.assertRaises(Invalid):
            peer_share.read(DATA, newest, True)
        self.assertEqual(peer_share.active(), {})
        for bad in ((ip, key, 1), ('10.8.0.2', 'DASH', 1), (ip, key, 5000)):
            with self.assertRaises(Invalid):
                peer_share.create(*bad, False)

    def test_name_is_chosen_when_left_empty(self):
        with patch.object(issue, 'NAMES', ('Sao Mai', 'Hải Âu')):
            names = [issue.create(DATA, form)['label'] for form in ({}, {'label': '  '}, {'label': ''})]
        self.assertEqual(set(names[:2]), {'Sao Mai', 'Hải Âu'})
        self.assertIn(names[2], ('Sao Mai 2', 'Hải Âu 2'))
        peer = issue.listed()[0]
        self.assertEqual(issue.change(DATA, peer['wg_ip'], peer['public_key'], {'label': ''})['label'], peer['label'])
        self.assertEqual(len(set(issue.NAMES)), len(issue.NAMES))

    def test_every_gateway_is_in_the_configuration(self):
        self.nas()
        warm = [dict(g, endpoint=g['endpoint'] or '203.0.113.8:7') for g in issue.gateways(DATA)]
        allowed = lambda a: [p.split('AllowedIPs = ')[1].split('\n')[0] for p in a['config'].split('[Peer]')[1:]]
        with patch.object(issue, 'gateways', return_value=warm):
            first = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3', 'dns': '192.168.7.7', 'gateway_allowed': '0.0.0.0/0'})
            key = issue.listed()[0]['public_key']
            self.assertEqual(allowed(first), ['10.8.0.0/29', '10.8.0.3/32, 0.0.0.0/0, 192.168.7.7/32', '10.8.0.4/32'])
            self.assertEqual(first['config'].count('PersistentKeepalive = 25'), 2)
            self.assertEqual([(g['wg_ip'], g['internet']) for g in first['gateways']], [('10.8.0.3', True), ('10.8.0.4', False)])
            # Another default: a device that follows it moves along, also the one before with its own choice does not.
            own = issue.create(DATA, {'label': 'b', 'gateway': '10.8.0.4', 'gateways': ['10.8.0.3']})
            other = issue.listed()[0]['public_key'] if issue.listed()[0]['public_key'] != key else issue.listed()[1]['public_key']
            moved = dict(DATA, default_gateway='10.8.0.4')
            self.assertEqual(allowed(issue.show(moved, first['wg_ip'], key)), ['10.8.0.0/29', '10.8.0.4/32, 0.0.0.0/0', '10.8.0.3/32, 192.168.7.7/32'])
            self.assertEqual(allowed(issue.show(dict(DATA, default_gateway='10.8.0.3'), own['wg_ip'], other)), ['10.8.0.0/29', '10.8.0.4/32, 0.0.0.0/0', '10.8.0.3/32'])
            # Taken away from one gateway, and never given back by the automatic permission.
            changed = issue.change(DATA, first['wg_ip'], key, {'label': 'a', 'gateway': '10.8.0.3', 'gateways': ['10.8.0.3']})
            self.assertEqual((allowed(changed), changed['settings']['gateways']), (['10.8.0.0/29', '10.8.0.3/32, 0.0.0.0/0'], ['10.8.0.3']))
            kept = issue.change(DATA, first['wg_ip'], key, {'label': 'a', 'gateway': '10.8.0.3'})  # No list: nothing changes.
            self.assertEqual(kept['settings']['gateways'], ['10.8.0.3'])
        cold = issue.show(DATA, own['wg_ip'], other)  # .4 is away, its last address is still known.
        self.assertEqual((cold['missing'], len(cold['gateways'])), ([], 2))

    def test_private_dns_stays_behind_its_gateway(self):
        self.nas()
        warm = [dict(g, endpoint='203.0.113.8:7') for g in issue.gateways(DATA)]
        with patch.object(issue, 'gateways', return_value=warm):
            first = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3', 'dns': '192.168.7.7', 'gateway_allowed': '192.168.5.0/24'})
            text = issue.show(dict(DATA, default_gateway='10.8.0.4'), first['wg_ip'], issue.listed()[0]['public_key'])['config']
        self.assertIn('AllowedIPs = 10.8.0.4/32, 192.168.5.0/24\n', text)
        self.assertIn('AllowedIPs = 10.8.0.3/32, 192.168.7.7/32\n', text)

    def test_dns_has_its_own_way_through_the_gateway(self):
        self.nas()
        warm = [dict(g, endpoint='203.0.113.8:7', relay=True) for g in issue.gateways(DATA)]
        allowed = lambda a: [p.split('AllowedIPs = ')[1].split('\n')[0] for p in a['config'].split('[Peer]')[1:]]
        with patch.object(issue, 'gateways', return_value=warm):
            def one(dns, through, **more):
                return allowed(issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3', 'gateways': ['10.8.0.3'], 'dns': dns, 'gateway_allowed': through, 'wg_ip': '10.8.0.5', **more}))[1]
            for dns, through, expected in (('198.51.100.12', '0.0.0.0/0', '0.0.0.0/0, 198.51.100.12/32'), ('198.51.100.12', '192.168.5.0/24', '192.168.5.0/24, 198.51.100.12/32'),
                                           ('1.1.1.1', '0.0.0.0/0', '0.0.0.0/0'), ('1.1.1.1', '192.168.5.0/24', '192.168.5.0/24, 1.1.1.1/32, 8.8.8.8/32'), ('10.8.0.1', '0.0.0.0/0', '0.0.0.0/0')):
                self.assertEqual(one(dns, through), '10.8.0.3/32, ' + expected)
                peer = issue.listed()[0]
                peer_removal.delete('wg0', peer['wg_ip'], peer['public_key'])
                with closing(sqlite3.connect(self.path)) as con, con:
                    for table in ('gateways', 'wg_peer_registry'):
                        con.execute('DELETE FROM %s WHERE wg_ip=?' % table, ('10.8.0.5',))
            # All others through the main gateway, and the default changed: the DNS server stays behind the earlier one.
            first = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3', 'dns': '198.51.100.12', 'relay': True})
            answer = issue.show(dict(DATA, default_gateway='10.8.0.4'), first['wg_ip'], issue.listed()[0]['public_key'])
        self.assertEqual(allowed(first), ['10.8.0.1/32', '10.8.0.3/32, 0.0.0.0/0, 198.51.100.12/32, 10.8.0.0/29'])
        self.assertEqual(allowed(answer), ['10.8.0.1/32', '10.8.0.4/32, 0.0.0.0/0, 10.8.0.0/29', '10.8.0.3/32, 198.51.100.12/32'])
        self.assertEqual(answer['settings']['through'], '0.0.0.0/0')

    def test_machines_can_be_told_apart(self):
        self.nas()
        with tempfile.TemporaryDirectory() as folder, patch.object(issue, 'DATA', Path(folder)):
            self.assertEqual([g['machine'] for g in issue.gateways(DATA)], ['', ''])
            (Path(folder) / 'controller-sync-status.json').write_text('{"gateways": [{"wg_ip": "10.8.0.3", "agent_version": "83"}, {"wg_ip": "10.8.0.4", "agent_version": "84-win"}]}')
            self.assertEqual([(g['machine'], g['version']) for g in issue.gateways(DATA)], [('NAS', '83'), ('Windows', '84-win')])
            shown = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3'})['gateways']
            self.assertEqual(shown[0]['label'], 'NAS')
            self.assertEqual(issue.name('10.8.0.3', 'NASKEY', '  NAS   nhà '), 'NAS nhà')
            self.assertEqual(issue.gateways(DATA)[0]['label'], 'NAS nhà')
            for bad in (('10.8.0.3', 'OTHER', 'x'), ('10.8.0.3', 'NASKEY', ''), ('10.8.0.3', 'NASKEY', 'x' * 61), ('10.8.0.9', 'NASKEY', 'x')):
                with self.assertRaises(Invalid):
                    issue.name(*bad)

    def test_unusable_nas(self):
        self.nas()
        for form in ({'gateway': '10.8.0.4'}, {'gateway': '10.8.0.2'}, {'gateway': '10.8.0.3', 'gateway_allowed': '10.8.0.0/29'},
                     {'gateway': '10.8.0.3', 'allowed': '0.0.0.0/0'}):
            with self.assertRaises(Invalid):
                issue.create(DATA, dict(form, label='a'))
        self.assertEqual(self.rows(), [])

    def test_addresses_are_never_reused(self):
        with closing(sqlite3.connect(self.path)) as con, con:
            con.execute("INSERT INTO gateways(wg_ip,role,public_key) VALUES('10.8.0.3','client','OLD')")
        self.wg['RANGE'], self.wg['ALL'] = '10.8.0.4/31', '0.0.0.0/0'
        self.assertEqual(issue.issue(DATA, 'NEW', 'client'), '10.8.0.6')
        with self.assertRaisesRegex(Invalid, 'hết IP'):
            issue.issue(DATA, 'NEXT', 'client')
        for wanted in ('10.8.0.2', '10.8.0.3', '10.8.0.5', '10.8.0.7', '10.9.0.1', 'x'):
            with self.assertRaises(Invalid):
                issue.issue(DATA, 'NEXT', 'client', wanted=wanted)
        with self.assertRaisesRegex(Invalid, 'đã có trên'):
            issue.issue(DATA, 'DASH', 'client')

    def test_failure_records_nothing(self):
        self.broken = True
        with self.assertRaises(subprocess.CalledProcessError):
            issue.issue(DATA, 'NEW', 'client', 'x')
        self.assertEqual(self.rows(), [])
        self.broken = False
        issue.issue(DATA, 'NEW', 'client')
        self.broken = True
        with self.assertRaises(subprocess.CalledProcessError):
            peer_removal.delete('wg0', '10.8.0.3', 'NEW')
        self.assertEqual(len(self.rows()), 1)

    def test_keep_and_withdraw(self):
        issue.issue(DATA, 'NEW', 'client')
        issue.issue(DATA, 'TWO', 'client')
        self.wg = {'DASH': '10.8.0.2/32', 'THIEF': '10.8.0.4/32'}  # WGDashboard restarted the interface.
        self.assertEqual(issue.keep('wg0', NET), ['10.8.0.4'])
        self.assertEqual(self.wg, {'DASH': '10.8.0.2/32', 'THIEF': '10.8.0.4/32', 'NEW': '10.8.0.3/32'})
        with self.assertRaises(Invalid):
            peer_removal.delete('wg0', '10.8.0.2', 'DASH')
        peer_removal.delete('wg0', '10.8.0.3', 'NEW')
        self.assertNotIn('NEW', self.wg)
        self.assertEqual(issue.keep('wg0', NET), ['10.8.0.4'])
        self.assertNotIn('NEW', self.wg)

    def test_delete_everything(self):
        self.nas()
        first = issue.create(DATA, {'label': 'a', 'gateway': '10.8.0.3'})
        with closing(sqlite3.connect(self.path)) as con:
            key = con.execute('SELECT public_key FROM gateways WHERE wg_ip=?', (first['wg_ip'],)).fetchone()[0]
        for ip, wrong in ((first['wg_ip'], 'NASKEY'), ('10.8.0.3', key)):
            with self.assertRaises(Invalid):
                peer_removal.delete('wg0', ip, wrong)
        self.assertEqual(peer_removal.delete('wg0', first['wg_ip'], key), 'client')
        self.assertNotIn(key, self.wg)
        with closing(sqlite3.connect(self.path)) as con:
            left = [t for t in peer_removal.tables(con) - {'removed_peers', 'sqlite_sequence'}
                    if any(first['wg_ip'] in map(str, r) or key in map(str, r) for r in con.execute('SELECT * FROM ' + t))]
            self.assertEqual((left, list(peer_removal.removed(con))), ([], [key]))
        from modules import gateway_manager
        with patch.object(gateway_manager, 'db_readonly', lambda: sqlite3.connect(self.path)):
            self.assertEqual(gateway_manager.export_gateway('10.8.0.3')['removed'], [key])
        self.assertEqual(issue.create(DATA, {'label': 'b'})['wg_ip'], first['wg_ip'])  # The address is free again.

    def test_late_list_does_not_bring_a_deleted_peer_back(self):
        import peer_registry_apply_v2 as registry
        issue.issue(DATA, 'NEW', 'client')
        peer_removal.delete('wg0', '10.8.0.3', 'NEW')
        with patch.object(registry, 'DB', self.path), patch.object(registry, 'wg_field', return_value={}), \
                patch.object(registry, 'read_managed', side_effect=lambda: ({'10.8.0.2': 'DASH', '10.8.0.3': 'NEW'}, 0)):
            registry.apply()
            with closing(sqlite3.connect(self.path)) as con, con:
                self.assertEqual([r[0] for r in con.execute('SELECT public_key FROM wg_peer_registry')], ['DASH'])
                con.execute('UPDATE removed_peers SET removed=removed-60')
            registry.apply()  # Still there a minute later: somebody made it again.
            with closing(sqlite3.connect(self.path)) as con:
                self.assertEqual(con.execute('SELECT count(*) FROM wg_peer_registry').fetchone()[0], 2)
                self.assertEqual(peer_removal.removed(con), {})

    def test_bad_input(self):
        for form in ({'label': 'a\x07'}, {'label': 'a', 'dns': 'x'}, {'label': 'a', 'allowed': '1.2.3.4;rm'}, {'label': 'a\u202e'}):
            with self.assertRaises(Invalid):
                issue.create(DATA, form)
        self.assertEqual(self.wg, {'DASH': '10.8.0.2/32'})
