"""Beta publishing must remain separate from stable images."""
from pathlib import Path
import unittest

import version

ROOT = Path(__file__).resolve().parents[3]


class BetaReleaseTests(unittest.TestCase):
    def test_beta_workflow_never_tags_latest(self):
        workflow = (ROOT / '.github/workflows/beta.yml').read_text(encoding='utf-8')
        self.assertIn('vbeta*', workflow)
        self.assertIn('--prerelease', workflow)
        self.assertNotIn('wg-suite:latest', workflow)
        self.assertIn('wg-suite:beta', workflow)
        stable = (ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8')
        self.assertIn('[[ "$N" =~ ^[0-9]+$ ]]', stable)

    @unittest.skipUnless(version.prerelease(version.VERSION), 'stable build')
    def test_windows_and_compose_use_the_same_beta(self):
        windows = (ROOT / 'app/windows/app/version.py').read_text(encoding='utf-8')
        compose = (ROOT / 'compose.beta.yml').read_text(encoding='utf-8')
        self.assertIn("VERSION = '%s-win'" % version.VERSION, windows)
        self.assertIn('wg-suite:' + version.VERSION, compose)
