"""What came with version 113 on the agent: its own key, switching on a computer, and the limit of the journal."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import nas_key
import nas_telemetry
import nas_wake
import pairing_crypto
import store


class Kept:
    """The settings of an interface, in memory."""
    def __init__(self, **data):
        self.data = data

    def setting(self, key, default=None):
        return self.data.get(key, default)

    def put(self, key, value):
        self.data[key] = value


class KeyTests(unittest.TestCase):
    def setUp(self):
        self.shared, self.own, self.said = 's' * 40, 'ab' * 32, []
        config = {'registration': {'enabled': True, 'key': self.shared}}
        self.kept = Kept(config=config)
        self.agent = SimpleNamespace(cfg=json.loads(json.dumps(config)), SESSION={'id': 'x'})
        item = patch.multiple(store, setting=self.kept.setting, put=self.kept.put)
        item.start()
        self.addCleanup(item.stop)

    def key(self):
        self.assertEqual(self.kept.data['config']['registration'], self.agent.cfg['registration'])
        return self.agent.cfg['registration']['key']

    def give(self, secret=None):
        nas_key.signed_in(self.agent, {'own_key': pairing_crypto.wrap(secret or self.shared, 'own-key:n1', self.own.encode())}, 'n1', self.said.append)

    def test_taken_and_kept(self):
        self.give()
        self.assertEqual((self.key(), self.agent.SESSION['id'], self.kept.data['key_change']), (self.own, None, {'shared': self.shared}))
        nas_key.signed_in(self.agent, {}, 'n2', self.said.append)
        self.assertEqual((self.key(), self.kept.data['key_change'], len(self.said)), (self.own, None, 2))  # The shared key is gone.
        nas_key.refused(self.agent, 'invalid registration signature', self.said.append)
        self.assertEqual(self.key(), self.own)
        self.assertFalse(any(self.own in s or self.shared in s for s in self.said))

    def test_comes_back_when_refused(self):
        self.give()
        nas_key.refused(self.agent, 'stale registration timestamp', self.said.append)
        self.assertEqual(self.key(), self.own)  # Not about the key.
        nas_key.refused(self.agent, 'invalid registration signature', self.said.append)
        self.assertEqual((self.key(), self.kept.data['key_change']), (self.shared, None))

    def test_wrong_answers(self):
        self.give('t' * 40)
        for wrong in (5, '', 'zz.1', 'é.é', None):
            nas_key.signed_in(self.agent, {'own_key': wrong}, 'n1', self.said.append)
        self.assertEqual(self.key(), self.shared)


class WakeTests(unittest.TestCase):
    def test_packet_and_once(self):
        sent, kept = [], Kept()

        class Link:
            def __init__(self, *args): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def setsockopt(self, *args): pass
            def bind(self, where): self.own = where[0]
            def sendto(self, packet, where): sent.append((self.own, where, packet))
        links = json.dumps([{'ifname': n, 'addr_info': [{'local': a, 'prefixlen': p}]} for n, a, p in (
            ('lo', '127.0.0.1', 8), ('eth0', '192.168.1.5', 24), ('wgs0', '10.9.9.2', 24), ('docker0', '172.17.0.1', 16), ('br-lan', '192.168.7.1', 24), ('br-0123456789ab', '172.18.0.1', 16), ('veth12ab', '172.19.0.1', 16), ('vEthernet (LAN)', '192.168.9.8', 24), ('ppp0', '1.2.3.4', 32))])
        order = {'wake': {'id': 'ab' * 8, 'mac': 'aa:bb:cc:dd:ee:0f'}}
        with patch.multiple(store, setting=kept.setting, put=kept.put), patch.object(nas_wake.wg_tunnel, 'run', lambda *a: links), patch.object(nas_wake.send, '__defaults__', (Link,)):
            self.assertIn('Đã gửi', nas_wake.heard(order, {'wgs0'}))
            self.assertEqual((nas_wake.heard(order, {'wgs0'}), nas_wake.report()), ('', {'order': 'ab' * 8, 'problem': ''}))
            self.assertEqual({(own, where[0]) for own, where, _ in sent}, {('192.168.1.5', '192.168.1.255'), ('192.168.7.1', '192.168.7.255'), ('192.168.9.8', '192.168.9.255')})
            self.assertEqual(sent[0][2], b'\xff' * 6 + bytes.fromhex('aabbccddee0f') * 16)
            sent.clear()
            pair = [{'id': c * 16, 'mac': 'aa:bb:cc:dd:ee:1' + c} for c in '12']
            self.assertEqual(nas_wake.heard({'wake': pair[1], 'wake_orders': pair}, {'wgs0'}).count('Đã gửi'), 2)
            self.assertEqual(nas_wake.heard({'wake': pair[1], 'wake_orders': pair}, {'wgs0'}), '')
            self.assertEqual({p[6:12].hex() for _, _, p in sent}, {'aabbccddee11', 'aabbccddee12'})
            self.assertEqual([w['order'] for w in nas_wake.reports()], ['ab' * 8, '1' * 16, '2' * 16])
            for wrong in ({}, {'wake': None}, {'wake': {'id': 'x', 'mac': 'aa:bb:cc:dd:ee:0f'}}, {'wake': {'id': 'cd' * 8, 'mac': 'aabb; reboot'}}):
                self.assertEqual(nas_wake.heard(wrong, set()), '')
        with patch.multiple(store, setting=kept.setting, put=kept.put), patch.object(nas_wake.wg_tunnel, 'run', lambda *a: '[]'):
            self.assertIn('LỖI', nas_wake.heard({'wake': {'id': 'ef' * 8, 'mac': 'aa:bb:cc:dd:ee:0f'}}, set()))
            self.assertTrue(nas_wake.report()['problem'])


class JournalTests(unittest.TestCase):
    def test_old_lines_go(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'agent-events.jsonl'
            old, new = json.dumps(['2020-01-01 00:00:00 GMT+7', 'old']), json.dumps(['2099-01-01 00:00:00 GMT+7', 'new'])
            path.with_suffix('.jsonl.1').write_text(old + '\n', encoding='utf-8')
            path.write_text('\n'.join([old, '{damaged', new]) + '\n', encoding='utf-8')
            journal = nas_telemetry.Journal(folder)
            journal.forget(nas_telemetry.timestamp())
            self.assertEqual((path.read_text(encoding='utf-8'), path.with_suffix('.jsonl.1').exists(), [r[1] for r in journal.snapshot()]), (new + '\n', False, ['new']))
            journal.add('later')
            self.assertEqual(len(nas_telemetry.Journal(folder).snapshot()), 2)


if __name__ == '__main__':
    unittest.main()
