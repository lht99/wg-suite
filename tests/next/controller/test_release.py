"""Packages: upload, GitHub, and the signed hand-over to an agent. No network, no Docker."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

os.environ.setdefault('WG_INTERFACE', 'wg0')
os.environ.setdefault('WG_NETWORK', '10.9.9.0/24')
import github
from modules import agent_registration as registration, agent_update as update
import release
from settings import Invalid
import windows_package

NEXT = str(release.number(release.VERSION) + 1)


def package(version=NEXT, top='wg-suite-phase%s/' % NEXT, extra=()):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as z:
        for name, text in (('Dockerfile', 'FROM x'), ('compose.yml', 'c'), ('PHASE.md', 'm'), ('app/launch.py', ''), ('tests/t.py', ''),
                           ('app/common/version.py', "import re\nVERSION = '%s'\n" % version), *extra):
            z.writestr(top + name, text)
    return out.getvalue()


class ReleaseTests(unittest.TestCase):
    def test_upload_becomes_a_build_context(self):
        version, content = release.from_zip(package(extra=[('app/../../evil', 'x'), ('app/next/a.py', '1')]))
        self.assertEqual(version, NEXT)
        with tarfile.open(fileobj=io.BytesIO(content)) as tar:
            self.assertEqual(sorted(tar.getnames()), ['Dockerfile', 'app/common/version.py', 'app/launch.py', 'app/next/a.py', 'compose.yml'])
        for bad in (b'x', package(top='a/b/')):
            with self.assertRaises(release.Refused):
                release.from_zip(bad)

    def test_only_the_newest_is_kept_and_only_newer_ones_are_shown(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertIsNone(release.prepared(folder))
            release.keep(folder, release.VERSION, b'x')
            self.assertIsNone(release.prepared(folder))
            release.keep(folder, NEXT, b'y')
            shown = release.prepared(folder)
            self.assertEqual((shown['version'], shown['image'], len(list(release.folder(folder).iterdir()))), (NEXT, 'wg-suite:v' + NEXT, 1))
            self.assertIn('docker build --network host -t wg-suite:v%s -' % NEXT, shown['command'])

    def test_own_package_can_be_built(self):
        with tarfile.open(fileobj=io.BytesIO(release.own())) as tar:
            names = tar.getnames()
        self.assertTrue({'Dockerfile', 'compose.yml', 'app/launch.py', 'app/windows/Install.cmd', 'app/common/guide.js'} <= set(names))
        self.assertFalse([n for n in names if '__pycache__' in n or n.startswith('app/release')])

    def test_github(self):
        content = package()
        asset = {'name': 'wg-suite-phase%s.zip' % NEXT, 'browser_download_url': 'https://github.com/a/b/releases/download/x/y.zip', 'digest': 'sha256:' + hashlib.sha256(content).hexdigest()}
        asked = []

        def get(url, limit):
            asked.append(url)
            return json.dumps({'assets': [{'name': 'other.zip'}, asset]}).encode() if 'api.github' in url else content
        self.assertEqual(github.fetch('a/b', get)[0], NEXT)
        github.latest('a/b', get=get)
        self.assertEqual(len(asked), 2)  # Remembered.
        asset['digest'] = 'sha256:' + '0' * 64
        with self.assertRaises(Invalid):
            github.fetch('a/b', get)
        asset.update(digest='', browser_download_url='https://example.com/y.zip')
        with self.assertRaises(Invalid):
            github.fetch('a/b', get)
        self.assertEqual(github.repository('https://github.com/a/b.git'), 'a/b')
        for bad in ('a', 'a/b/c', '../b', 'https://x.com/a/b'):
            with self.assertRaises(Invalid):
                github.repository(bad)

    def test_windows_package_names_the_controller_but_holds_no_key(self):
        with zipfile.ZipFile(io.BytesIO(windows_package.build('vpn.example.com', 9555))) as z:
            self.assertEqual(json.loads(z.read('WG-Agent-Windows/controller.json')), {'controller': 'vpn.example.com', 'port': 9555})
            self.assertIn('WG-Agent-Windows/app/service.py', z.namelist())


class HandOverTests(unittest.TestCase):
    def setUp(self):
        self.secret, self.token = 'k' * 40, 't' * 43
        registration._SESSIONS[self.token] = ('10.9.9.2', 'key', int(time.time()) + 600)
        self.addCleanup(registration._SESSIONS.pop, self.token)
        for item in (patch.dict(os.environ, WG_AGENT_REGISTRATION_KEY=self.secret), patch.dict(update._MADE, clear=True), patch.object(update, 'VERSION', NEXT)):
            item.start()
            self.addCleanup(item.stop)
        sys.path.append(str(Path(update.__file__).resolve().parents[2] / 'agent'))
        self.addCleanup(sys.path.pop)
        import nas_update
        self.nas = nas_update
        key = registration.session_key(self.secret, self.token)

        class Agent:
            SESSION = {'id': self.token, 'key': key, 'expires': int(time.time()) + 600}
            CONTROLLER = {'version': NEXT}
            cfg = {'wg_ip': '10.9.9.2', 'controller': 'c', 'port': 1}

            @staticmethod
            def signed_request(payload, key):
                return dict(payload, signature=registration.sign_request(payload, key))
        self.agent = Agent

    def test_agent_receives_the_same_bytes(self):
        version, content = self.nas.fetch(self.agent, 'windows', lambda req, *rest: json.loads(json.dumps(update.agent_update(req))))
        self.assertEqual((version, content), (NEXT, update.package('windows')[0]))

    def test_changed_answers_are_refused(self):
        def changed(**change):
            return lambda req, *rest: dict(update.agent_update(req), **change)
        for change in ({'data': base64.b64encode(b'evil').decode()}, {'version': '999'}, {'mac': '0' * 64}, {'mac': None}):
            with self.assertRaises(self.nas.Failed, msg=change):
                self.nas.fetch(self.agent, 'windows', changed(**change))
        kept = []

        def replay(req, *rest):  # A true answer to another question.
            kept.append(update.agent_update(req))
            return kept[0]
        self.nas.part(self.agent, 'windows', 0, replay)
        with self.assertRaises(self.nas.Failed):
            self.nas.part(self.agent, 'windows', 0, replay)

    def test_unsigned_and_older_are_refused(self):
        self.assertEqual(update.agent_update({'gateway_ip': '10.9.9.2', 'session_id': self.token})['status'], 'error')
        with patch.object(update, 'VERSION', '1'), self.assertRaises(self.nas.Failed):
            self.nas.fetch(self.agent, 'windows', lambda req, *rest: update.agent_update(req))


if __name__ == '__main__':
    unittest.main()
