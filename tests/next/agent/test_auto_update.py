"""Auto-update from the Controller: Windows only, once per newer version, never a version that failed to boot."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import nas_update
import store


class FakeWin:
    def __init__(self, failures=None):
        self.failures = failures or {}

    def failure(self, root, version):
        return self.failures.get(version, '')


def agent(version):
    return type('A', (), {'CONTROLLER': {'version': version}})()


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

    def test_nas_without_windows_does_nothing(self):
        self.assertEqual(self.run_auto(None), [])

    def test_toggle_flag(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(store, 'ROOT', Path(folder)):
            self.assertTrue(nas_update.auto_enabled())  # on by default
            nas_update.set_auto(False)
            self.assertFalse(nas_update.auto_enabled())
            nas_update.set_auto(True)
            self.assertTrue(nas_update.auto_enabled())


if __name__ == '__main__':
    unittest.main()
