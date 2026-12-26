import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.update(WG_STATE_DIR=ROOT.name, WG_NETWORK='10.8.0.0/24', WG_INTERFACE='wg7')
sys.path[:0] = [str(Path(__file__).resolve().parents[3] / p) for p in ('app/next/controller', 'app/common')]
import main


class PrivateFilesTests(unittest.TestCase):
    def test_open_files_of_an_earlier_version_are_closed(self):
        calls = {}
        with tempfile.TemporaryDirectory() as folder:
            data = Path(folder) / 'data'
            with patch.object(main, 'DATA', data), patch.object(main.os, 'umask') as umask, \
                    patch.object(main.os, 'chmod', lambda p, mode: calls.__setitem__(Path(p).name, mode)):
                main.private_files()  # Not installed yet.
                self.assertEqual(calls, {})
                data.mkdir()
                for name in ('gateway.db', 'gateway.db-wal', 'agent-enroll.db'):
                    (data / name).touch()
                main.private_files()
                umask.assert_called_with(0o077)
        self.assertEqual(calls, {'data': 0o700, 'gateway.db': 0o600, 'gateway.db-wal': 0o600, 'agent-enroll.db': 0o600})

    @unittest.skipIf(os.name == 'nt', 'needs Unix permissions')
    def test_real_modes(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(main, 'DATA', Path(folder)):
            path = Path(folder) / 'gateway.db'
            path.touch(0o644)
            old = os.umask(0)
            try:
                main.private_files()
                (Path(folder) / 'new').touch()
            finally:
                os.umask(old)
            for item in Path(folder).iterdir():
                self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600)
