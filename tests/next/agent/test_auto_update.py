"""Auto-update from the Controller: Windows only, once per newer version, never a version that failed to boot."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import nas_update
import store
import version


class FakeWin:
    def __init__(self, failures=None):
        self.failures = failures or {}

    def failure(self, root, version):
        return self.failures.get(version, '')


def agent(version):
    return type('A', (), {'CONTROLLER': {'version': version}})()


def client(version):
    return type('C', (), {'controller_version': version})()


class AutoUpdateTests(unittest.TestCase):
    def setUp(self):
        nas_update._TRIED.clear()
        nas_update.STATUS.update(state='', text='')

    def run_auto(self, win, enabled=True, version='999'):
        started = []
        with patch.object(nas_update, 'windows', win), patch.object(nas_update, 'newer', lambda v: True), \
                patch.object(nas_update, 'auto_enabled', lambda: enabled), \
                patch.object(nas_update, 'start', lambda a, r, l: started.append(a.CONTROLLER['version'])):
            nas_update.auto(agent(version), None, lambda *x: None)
            nas_update.auto(agent(version), None, lambda *x: None)  # second call: same version
        return started

    def test_installs_once_per_newer_version(self):
        self.assertEqual(self.run_auto(FakeWin()), ['999'])  # one install, not twice

    def test_skips_a_version_that_failed_to_boot(self):
        self.assertEqual(self.run_auto(FakeWin({'999': 'không lên được'})), [])

    def test_off_does_nothing(self):
        self.assertEqual(self.run_auto(FakeWin(), enabled=False), [])

    def test_auto_follows_release_channel(self):
        for installed, offered, expected in [('beta138.2', 'beta138.3', True), ('beta138.2', '138', True),
                                             ('137', 'beta138.3', False), ('137', '138', True)]:
            with self.subTest(installed=installed, offered=offered):
                nas_update._TRIED.clear()
                with patch.object(nas_update, 'windows', FakeWin()), patch.object(nas_update, 'auto_enabled', lambda: True), \
                        patch.object(nas_update, 'newer', lambda v: version.newer(v, installed)), \
                        patch.object(nas_update, 'start') as gateway_start, patch.object(nas_update, 'client_start') as client_start:
                    nas_update.auto(agent(offered), None, lambda *x: None)
                    self.assertEqual(gateway_start.called, expected)
                    nas_update._TRIED.clear()  # Both roles share the process-local retry cache in this test.
                    nas_update.client_auto(client(offered), lambda *x: None)
                    self.assertEqual(client_start.called, expected)

    def test_nas_without_windows_does_nothing(self):
        self.assertEqual(self.run_auto(None), [])

    def run_auto_clock(self, win, clock, version='999'):
        started = []
        with patch.object(nas_update, 'windows', win), patch.object(nas_update, 'newer', lambda v: True), \
                patch.object(nas_update, 'auto_enabled', lambda: True), \
                patch.object(nas_update.time, 'monotonic', lambda: clock[0]), \
                patch.object(nas_update, 'start', lambda a, r, l: started.append(a.CONTROLLER['version'])):
            nas_update.auto(agent(version), None, lambda *x: None)
            nas_update.auto(agent(version), None, lambda *x: None)  # within the cooldown: no repeat
            clock[0] += nas_update.RETRY + 1
            nas_update.auto(agent(version), None, lambda *x: None)  # after the cooldown: a transient failure is retried
        return started

    def test_retries_the_same_version_after_the_cooldown(self):
        self.assertEqual(self.run_auto_clock(FakeWin(), [1000.0]), ['999', '999'])

    def test_a_rolled_back_version_is_never_retried_even_after_the_cooldown(self):
        self.assertEqual(self.run_auto_clock(FakeWin({'999': 'không lên được'}), [1000.0]), [])

    def test_client_installs_once_and_retries_after_the_cooldown(self):
        started, clock = [], [1000.0]
        with patch.object(nas_update, 'windows', FakeWin()), patch.object(nas_update, 'newer', lambda v: True), \
                patch.object(nas_update, 'auto_enabled', lambda: True), \
                patch.object(nas_update.time, 'monotonic', lambda: clock[0]), \
                patch.object(nas_update, 'client_start', lambda c, l: started.append(c.controller_version)):
            nas_update.client_auto(client('999'), lambda *x: None)
            nas_update.client_auto(client('999'), lambda *x: None)  # within the cooldown: no repeat
            clock[0] += nas_update.RETRY + 1
            nas_update.client_auto(client('999'), lambda *x: None)  # after the cooldown: retried
        self.assertEqual(started, ['999', '999'])

    def test_toggle_flag(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(store, 'ROOT', Path(folder)):
            self.assertTrue(nas_update.auto_enabled())  # on by default
            nas_update.set_auto(False)
            self.assertFalse(nas_update.auto_enabled())
            nas_update.set_auto(True)
            self.assertTrue(nas_update.auto_enabled())


if __name__ == '__main__':
    unittest.main()
