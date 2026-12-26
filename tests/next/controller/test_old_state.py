import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.update(WG_STATE_DIR=ROOT.name, WG_NETWORK='10.8.0.0/24', WG_INTERFACE='wg7')
sys.path[:0] = [str(Path(__file__).resolve().parents[3] / p) for p in ('app/next/controller', 'app/common')]
from modules import gateway_db
import old_state
from settings import Invalid
import wg_tunnel

CONF = wg_tunnel.text('10.9.9.1/24', wg_tunnel.new_key(), 51000, (), True)


class OldStateTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name) / 'state'
        self.state.mkdir()
        self.links, self.started = ['wg0'], []

        def restore(state):
            self.started.append(sorted(wg_tunnel.saved(state)))
        for item in (patch.object(wg_tunnel, 'interfaces', lambda: self.links), patch.object(wg_tunnel, 'networks_in_use', lambda: []),
                     patch.object(wg_tunnel, 'udp_free', lambda port: True), patch.object(wg_tunnel, 'restore', restore)):
            item.start()
            self.addCleanup(item.stop)

    def database(self):
        path = Path(tempfile.mkstemp(dir=ROOT.name)[1])
        gateway_db.init_db(path)
        con = sqlite3.connect(path)
        con.execute("INSERT INTO gateways(wg_ip,role,public_key) VALUES('10.9.9.2','gateway','K')")
        con.commit()
        con.close()
        return path.read_bytes()

    def archive(self, base='state/', folder='', suite=True, **replace):
        settings = {'interface': 'wgs0', 'network': '10.9.9.0/24', 'port': 9555, 'key': 'k' * 40, 'public_host': '1.2.3.4', 'peer_dns': '9.9.9.9', 'host_only': [], 'auth': {'hash': 'OLD'}}
        files = {folder + 'settings.json': json.dumps(settings), folder + 'data/gateway.db': self.database(), folder + 'wireguard/wgs0.conf': CONF, folder + 'data/other.txt': 'x'}
        if suite:
            files['suite.json'] = json.dumps({'mode': 'controller', 'folder': folder.rstrip('/'), 'settings': {}})
        files.update(replace)
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode='w:gz') as tar:
            for name, content in files.items():
                if content is not None:
                    raw = content if isinstance(content, bytes) else content.encode()
                    item = tarfile.TarInfo(base + name)
                    item.size = len(raw)
                    tar.addfile(item, io.BytesIO(raw))
        return out.getvalue()

    def test_take_and_finish(self):
        for base, folder in (('state/', ''), ('./', ''), ('', 'v2/'), ('state-test/', 'mode-controller/')):
            found = old_state.take(self.archive(base, folder), self.state)
            self.assertEqual((found['interface'], found['made'], found['port'], found['udp_port'], found['machines'], found['public_host']), ('wgs0', True, 9555, 51000, 1, '1.2.3.4'))
            self.assertEqual((self.state / 'wireguard/wgs0.conf').read_text(), CONF)
            self.assertEqual((self.state / 'import/registration.key').read_text().strip(), 'k' * 40)
            self.assertNotIn('OLD', ''.join(p.read_text('utf-8', 'replace') for p in (self.state / 'import').iterdir()))
            self.assertEqual(old_state.finish(self.state), {'peer_dns': '9.9.9.9'})
            self.assertFalse((self.state / 'import').exists())
        self.assertEqual(self.started, [['wgs0']] * 4)
        self.assertEqual(old_state.finish(self.state), {})

    def test_two_controllers_in_one_folder(self):
        old = json.dumps({'interface': 'wg0', 'key': 'x' * 40})
        found = old_state.take(self.archive(folder='v2/', **{'settings.json': old}), self.state)
        self.assertEqual(found['interface'], 'wgs0')

    def test_interface_made_elsewhere(self):
        self.links.append('wgs0')
        found = old_state.take(self.archive(**{'wireguard/wgs0.conf': None}), self.state)
        self.assertEqual((found['made'], found['present'], self.started), (False, True, []))

    def test_restore_beside_the_running_interface_of_another_program(self):
        """The file has its key now; the running interface is used when it is the same one."""
        self.links.append('wgs0')
        same = wg_tunnel.public_key(old_state.PRIVATE.search(CONF)[1])
        for about, key, made in (({'elsewhere': True}, same, False), ({'elsewhere': True}, 'other', None), ({}, same, None)):
            with patch.object(wg_tunnel, 'run', lambda *a: key + '\n'):
                content = self.archive(**{'backup.json': json.dumps(dict(about, format=1))})
                if made is None:
                    with self.assertRaises(Invalid):
                        old_state.take(content, self.state)
                else:
                    self.assertEqual(old_state.take(content, self.state)['made'], made)

    def test_backup_can_be_taken_over(self):
        (self.state / 'data').mkdir()
        (self.state / 'data/gateway.db').write_bytes(self.database())
        (self.state / 'wireguard').mkdir()
        (self.state / 'wireguard/wgs0.conf').write_text(CONF, newline='\n')
        data = {'interface': 'wgs0', 'network': '10.9.9.0/24', 'port': 9555, 'key': 'k' * 40, 'public_host': 'x', 'auth': {'hash': 'SECRET-HASH'}, 'trusted': ['a']}
        sealed, whole = old_state.backup(self.state, data, 'mật khẩu dài')
        self.assertTrue(whole)
        for secret in (b'k' * 40, CONF.encode()[20:60], b'SQLite'):
            self.assertNotIn(secret, sealed)
        self.assertNotIn('SECRET-HASH', json.dumps({k: v.decode('utf-8', 'replace') for k, v in old_state.members(old_state.unseal(sealed, 'mật khẩu dài')).items()}))
        fresh = self.state.parent / 'fresh'
        fresh.mkdir()
        for content, password in ((sealed, ''), (sealed, 'sai mật khẩu'), (sealed[:-1] + bytes([sealed[-1] ^ 1]), 'mật khẩu dài'), (sealed[:40], 'mật khẩu dài')):
            with self.assertRaises(Invalid):
                old_state.take(content, fresh, password)
        found = old_state.take(sealed, fresh, 'mật khẩu dài')
        self.assertEqual((found['made'], found['machines'], found['port']), (True, 1, 9555))
        self.assertEqual((fresh / 'wireguard/wgs0.conf').read_text(), CONF)
        with self.assertRaises(Invalid):
            old_state.backup(self.state, data, 'ngắn')
        self.assertFalse(old_state.backup(self.state, dict(data, interface='wg0'), 'mật khẩu dài')[1])

    def test_backup_and_import_have_the_same_structure(self):
        """Back up, import, back up again: every part must be the same, and nothing may be left out."""
        (self.state / 'data').mkdir()
        path = self.state / old_state.DATABASE
        path.write_bytes(self.database())
        con = sqlite3.connect(path)
        for table in ('issued_peers', 'issued_secrets', 'admin_api_labels', 'paused_peers', 'admin_gateway_roles', 'some_later_table'):
            con.execute('CREATE TABLE %s (a TEXT, b TEXT)' % table)
            con.execute('INSERT INTO %s VALUES(?,?)' % table, (table, 'Điện thoại'))
        con.execute('DROP TABLE issued_peers')
        con.execute('CREATE TABLE issued_peers (wg_ip TEXT, public_key TEXT, kind TEXT, created INTEGER)')
        con.commit()
        con.close()
        (self.state / old_state.CLI_KEYS).write_text('{"x": 1}')
        (self.state / 'wireguard').mkdir()
        (self.state / old_state.INTERFACE_FILE.replace('%s', 'wgs0')).write_text(CONF, newline='\n')
        data = {'version': 1, 'interface': 'wgs0', 'network': '10.9.9.0/24', 'address': '10.9.9.1', 'port': 9555, 'key': 'k' * 40, 'public_host': 'x', 'peer_dns': '9.9.9.9', 'default_gateway': '10.9.9.2', 'host_only': ['10.9.9.7']}
        first = old_state.members(old_state.unseal(old_state.backup(self.state, data, 'mật khẩu dài')[0], 'mật khẩu dài'))
        self.assertEqual(set(first), {'state/' + n for n in (old_state.ABOUT, old_state.SETTINGS, old_state.DATABASE, old_state.CLI_KEYS, 'wireguard/wgs0.conf')})

        fresh = self.state.parent / 'fresh'
        (fresh / 'data').mkdir(parents=True)
        found = old_state.take(old_state.backup(self.state, data, 'mật khẩu dài')[0], fresh, 'mật khẩu dài')
        folder = fresh / 'import'  # What the installation then puts in place.
        again = dict(data, key=(folder / 'registration.key').read_text().strip(), port=found['port'], network=found['network'], host_only=[found['host_only']])
        (folder / 'gateway.db').replace(fresh / old_state.DATABASE)
        (folder / 'gateway_cli_keys.json').replace(fresh / old_state.CLI_KEYS)
        again.update(old_state.finish(fresh))
        second = old_state.members(old_state.unseal(old_state.backup(fresh, again, 'mật khẩu khác')[0], 'mật khẩu khác'))
        self.assertEqual(set(second), set(first))
        for name in first:
            if name.endswith('.db'):
                dump = []
                for content in (first[name], second[name]):
                    copy = Path(tempfile.mkstemp(dir=ROOT.name)[1])
                    copy.write_bytes(content)
                    con = sqlite3.connect(copy)
                    dump.append(list(con.iterdump()))
                    con.close()
                self.assertEqual(*dump)
            elif name.endswith('.json'):
                self.assertEqual(json.loads(first[name]), json.loads(second[name]), name)
            else:
                self.assertEqual(first[name], second[name], name)

    def test_a_later_format_is_refused_by_name(self):
        with self.assertRaisesRegex(Invalid, 'bản 99'):
            old_state.take(self.archive(**{'backup.json': json.dumps({'format': 2, 'version': '99'})}), self.state)
        self.assertFalse((self.state / 'import').exists())

    def test_refused(self):
        bad = [b'', b'not an archive', self.archive(**{'data/gateway.db': None}), self.archive(**{'data/gateway.db': b'SQLite format 3\0' + b'x' * 5000}),
               self.archive(**{'settings.json': '{}', 'suite.json': '{}'}), self.archive(**{'wireguard/wgs0.conf': CONF + 'PostUp = touch /tmp/x\n'}),
               self.archive(**{'wireguard/wgs0.conf': CONF.replace('[Interface]', '[Interface]\nPostUp = id')}), self.archive(**{'wireguard/wgs0.conf': 'PreUp = id\n' + CONF}),
               self.archive(**{'wireguard/wgs0.conf': '[Interface]\n'})]
        for number, archive in enumerate(bad):
            with self.assertRaises(Invalid, msg=number):
                old_state.take(archive, self.state)
            self.assertFalse((self.state / 'wireguard').exists(), number)
        self.links.append('wgs0')
        with self.assertRaises(Invalid):
            old_state.take(self.archive(), self.state)

    def test_files_of_the_user_are_not_touched(self):
        (self.state / 'import').mkdir()
        (self.state / 'import/gateway.db').write_text('mine')
        with self.assertRaises(Invalid):
            old_state.take(self.archive(), self.state)
        self.assertEqual((self.state / 'import/gateway.db').read_text(), 'mine')
        self.assertEqual(old_state.finish(self.state), {})
        self.assertTrue((self.state / 'import/gateway.db').exists())


if __name__ == '__main__':
    unittest.main()
