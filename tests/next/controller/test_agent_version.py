import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from modules import sync_diagnostics as diagnostics
from modules.agent_registration import sign_request
import version

SECRET = 'm' * 40


class VersionTests(unittest.TestCase):
    def register(self, stats, ok=True, **extra):
        request = dict({'cmd': 'agent_register_v2', 'wg_ip': '100.100.100.100'}, **extra)
        stats.observe(dict(request, signature=sign_request(request, SECRET)), {'status': 'ok' if ok else 'error'})
        return stats.rows['100.100.100.100']['agent_version']

    def test_version_is_recorded_only_from_an_accepted_registration(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, WG_AGENT_REGISTRATION_KEY=SECRET, WG_SYNC_STATS='1',
                                                                 WG_SYNC_STATUS_FILE=str(Path(folder) / 'status.json')):
            stats = diagnostics.SyncDiagnostics(lambda *a: None)
            self.assertIsNone(self.register(stats, ok=False, agent_version='75'))
            self.assertEqual(self.register(stats, agent_version='75'), '75')
            stats.write_status(1e12)
            self.assertEqual(json.loads((Path(folder) / 'status.json').read_text())['gateways'][0]['agent_version'], '75')
            self.assertIsNone(self.register(stats))  # An older agent took over.
            self.assertIsNone(self.register(stats, agent_version='<b>'))

    def test_clean(self):
        for value in (75, None, '', 'x' * 17, '7 5', '<b>', '75\n'):
            self.assertIsNone(version.clean(value), value)
        self.assertEqual(version.clean(version.VERSION), version.VERSION)

    def test_sync_version_respects_update_channel(self):
        with patch.object(version, 'VERSION', 'beta138.3'):
            self.assertEqual(version.sync_version('beta138.2-win'), 'beta138.3')
            for installed in ('137-win', 'beta138.2', None, {'invalid': True}):
                self.assertEqual(version.sync_version(installed), version.BETA_BASE)
            self.assertEqual(version.sync_version('147-win', beta=True), 'beta138.3')
        with patch.object(version, 'VERSION', '138'):
            self.assertEqual(version.sync_version('137-win'), '138')
            self.assertEqual(version.sync_version('beta138.3-win'), '138')
