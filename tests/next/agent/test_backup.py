"""Copies of the settings that go to the Controller, and what comes back."""
import base64
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import keep
import nas_backup
import nas_manual
import pairing_crypto
import store
import wg_tunnel

PRIVATE = base64.b64encode(b'p' * 32).decode()
KEY = 'k' * 40
ROUTE = {'network': '11.11.11.11/32', 'key': base64.b64encode(b'n' * 32).decode(), 'wg_ip': '10.8.0.2'}
GOOD = {'private': PRIVATE, 'listen_port': 51999, 'forward': True, 'relay': False, 'keepalive': 7, 'manual_routes': [ROUTE], 'log_days': 30}


class BackupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.kept, self.sent = Path(folder.name), {nas_manual.SETTING: [ROUTE], 'log_days': 30}, []
        self.reply = {'status': 'ok'}
        self.agent = SimpleNamespace(cfg={'interface': 'wgs0', 'wg_ip': '10.8.0.5', 'controller': 'c', 'port': 1, 'persistent_keepalive': 7, 'registration': {'key': KEY}},
                                     CONTROLLER={'version': '114'}, SESSION={'id': 's', 'key': 'x'}, signed_request=lambda p, k: p, request_controller=lambda req, *a: self.sent.append(req) or self.reply)
        for item in (patch.multiple(store, ROOT=self.root, STATE=self.root / 'wgs0', setting=lambda k, d=None: self.kept.get(k, d), put=self.kept.__setitem__, set_keepalive=lambda path, n: self.kept.update(keepalive=n)),):
            item.start()
            self.addCleanup(item.stop)
        nas_backup._LOOKED.clear()
        (self.root / 'wgs0').mkdir()

    def interface(self):
        keep.write_tunnel(self.root / wg_tunnel.FOLDER / 'wgs0.conf', wg_tunnel.text('10.8.0.5/24', PRIVATE, 51999, [], True))

    def tick(self, now=1000):
        nas_backup._LOOKED.clear()
        nas_backup.tick(self.agent, lambda: now)
        return len(self.sent)

    def test_sent_when_something_changed_and_once_a_day(self):
        self.assertEqual(self.tick(), 0)  # Not made here: that key belongs to another program.
        self.interface()
        self.agent.CONTROLLER['version'] = '113'
        self.assertEqual(self.tick(), 0)
        self.agent.CONTROLLER['version'] = '114'
        self.reply = {'status': 'error'}
        self.assertEqual((self.tick(), self.tick()), (1, 2))  # Tried again until it arrived.
        self.reply = {'status': 'ok'}
        self.assertEqual((self.tick(), self.tick(1500), self.tick(1000 + 90000)), (3, 3, 4))
        data = json.loads(pairing_crypto.unwrap(KEY, 'agent-backup:' + self.sent[0]['nonce'], self.sent[0]['sealed'], 16384))
        self.assertEqual(data, GOOD)
        self.assertNotIn(PRIVATE, json.dumps(self.sent))
        self.kept[nas_manual.SETTING] = []
        self.assertEqual(self.tick(91500), 5)
        nas_backup.tick(self.agent)  # Looks at most once a minute.
        self.assertEqual(len(self.sent), 5)

    def test_settings_put_back_once(self):
        order = lambda data, number='a': {'restore': {'id': number * 16, 'sealed': pairing_crypto.wrap(KEY, 'agent-restore:' + number * 16, json.dumps(data).encode())}}
        self.kept.update({nas_manual.SETTING: [], 'log_days': 7})
        wrong = dict(GOOD, manual_routes=[dict(ROUTE, network='x')])
        for bad in ({}, {'restore': 5}, order(5), order({}), order(wrong), order(dict(GOOD, log_days=9)), order(dict(GOOD, manual_routes=[ROUTE] * 40)), order(dict(GOOD, keepalive='7'))):
            self.assertEqual(nas_backup.heard(self.agent, bad, 'P'), '')
        self.assertEqual(self.kept[nas_manual.SETTING], [])
        self.assertIn('1 route', nas_backup.heard(self.agent, order(GOOD), 'P'))
        self.assertEqual((self.kept[nas_manual.SETTING], self.kept['log_days'], self.kept['keepalive'], self.agent.cfg['persistent_keepalive']), ([ROUTE], 30, 7, 7))
        self.kept[nas_manual.SETTING] = []
        self.assertEqual(nas_backup.heard(self.agent, order(GOOD), 'P'), '')

    def test_copy_for_a_new_machine(self):
        self.assertEqual(nas_backup.whole(GOOD)['settings'], {nas_manual.SETTING: [ROUTE], 'log_days': 30})
        for change in ({'private': 'x'}, {'listen_port': 80}, {'listen_port': '51999'}, {'forward': 1}, {'relay': None}, {'manual_routes': 5}):
            with self.assertRaises(ValueError):
                nas_backup.whole(dict(GOOD, **change))
        nas_backup.adopt()
        self.kept.clear()
        nas_backup.nas_install.write_record(self.root / 'wgs0' / nas_backup.KEPT, {'version': 1, 'settings': {nas_manual.SETTING: [ROUTE], 'log_days': 30}})
        nas_backup.adopt()
        nas_backup.adopt()
        self.assertEqual(self.kept, {nas_manual.SETTING: [ROUTE], 'log_days': 30})


if __name__ == '__main__':
    unittest.main()
