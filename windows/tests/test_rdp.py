"""Remote Desktop for the VPN. Never touches the registry or the firewall of this computer."""
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
import win
import win_rdp

NET = ['10.9.9.0/24']


class RemoteDesktopTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name) / 'rdp.json'
        self.registry = {(win_rdp.WINDOWS, 'EditionID'): 'Professional', (win_rdp.TERMINAL, win_rdp.DENY): 1, (win_rdp.LISTENER, win_rdp.SIGN_IN_FIRST): 0}
        self.rules, self.service, self.firewall = {}, 1056, 0
        for target, name, new in ((win_rdp, 'value', lambda path, name: self.registry.get((path, name))), (win_rdp, 'put', lambda path, name, number: self.registry.update({(path, name): number})),
                                  (win_rdp, 'answers', lambda port: True), (win, 'text_of', self.command)):
            patcher = patch.object(target, name, new)
            patcher.start()
            self.addCleanup(patcher.stop)
        silent = patch('builtins.print')
        silent.start()
        self.addCleanup(silent.stop)

    def command(self, words, timeout=30):
        code = 0
        if words[0] == 'sc.exe':
            code = self.service
        elif 'delete' in words:
            self.rules.pop(words[-1][5:], None)
        elif self.firewall:
            code = 1
        else:
            self.rules[next(w for w in words if w.startswith('name='))[5:]] = words[9:]
        return SimpleNamespace(returncode=code, stdout='', stderr='')

    def deny(self):
        return self.registry[win_rdp.TERMINAL, win_rdp.DENY], self.registry[win_rdp.LISTENER, win_rdp.SIGN_IN_FIRST]

    def test_on_and_off(self):
        win_rdp.switch_on(self.file, NET)
        self.assertEqual((self.deny(), win_rdp.active(self.file)), ((0, 1), 3389))
        self.assertEqual(self.rules, {'WG Agent RDP TCP': ['protocol=TCP', 'localport=3389', 'remoteip=10.9.9.0/24'], 'WG Agent RDP UDP': ['protocol=UDP', 'localport=3389', 'remoteip=10.9.9.0/24']})
        win_rdp.switch_on(self.file, NET)  # Twice: what was before is not forgotten.
        win_rdp.switch_off(self.file)
        self.assertEqual((self.deny(), self.rules, win_rdp.active(self.file), self.file.exists()), ((1, 0), {}, 0, False))

    def test_it_was_on_before(self):
        self.registry[win_rdp.TERMINAL, win_rdp.DENY] = 0
        self.assertTrue(win_rdp.view(self.file)['before'])
        self.assertEqual(win_rdp.active(self.file), 0)  # Not by us, so the Controller does not hear of it.
        win_rdp.switch_on(self.file, NET)
        win_rdp.switch_off(self.file)
        self.assertEqual((self.deny(), self.rules), ((0, 0), {}))

    def test_nothing_is_left_after_a_failure(self):
        for name, number in (('service', 1058), ('firewall', 1)):
            with self.subTest(name), patch.object(self, name, number), self.assertRaises(win_rdp.Refused):
                win_rdp.switch_on(self.file, NET)
            self.assertEqual((self.deny(), self.rules, self.file.exists()), ((1, 0), {}, False))

    def test_refusals(self):
        with self.assertRaisesRegex(win_rdp.Refused, 'chưa vào VPN'):
            win_rdp.switch_on(self.file, [])
        self.registry[win_rdp.POLICY, win_rdp.DENY] = 1
        with self.assertRaisesRegex(win_rdp.Refused, 'Group Policy'):
            win_rdp.switch_on(self.file, NET)
        del self.registry[win_rdp.POLICY, win_rdp.DENY]
        self.registry[win_rdp.WINDOWS, 'EditionID'] = 'CoreSingleLanguage'
        with self.assertRaisesRegex(win_rdp.Refused, 'Home'):
            win_rdp.switch_on(self.file, NET)
        self.assertEqual((self.deny(), self.rules), ((1, 0), {}))

    def test_follows_the_network_and_the_port(self):
        win_rdp.keep_up(self.file, NET, True)
        self.assertEqual(self.rules, {})  # Never on by itself.
        win_rdp.switch_on(self.file, NET)
        self.registry[win_rdp.LISTENER, 'PortNumber'] = 3390
        win_rdp.keep_up(self.file, ['10.9.8.0/24'])
        self.assertEqual(self.rules['WG Agent RDP TCP'], ['protocol=TCP', 'localport=3390', 'remoteip=10.9.8.0/24'])
        self.rules.clear()
        win_rdp.keep_up(self.file, ['10.9.8.0/24'], True)
        self.assertEqual(len(self.rules), 2)
        win_rdp.keep_up(self.file, [])
        self.assertEqual((self.deny(), self.rules), ((1, 0), {}))


if __name__ == '__main__':
    unittest.main()
