"""What the page says about newer versions, the package for Windows, and how a Windows agent receives it. No network."""
import base64
import io
import json
import os
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import Mock, patch
import zipfile

os.environ.setdefault('WG_INTERFACE', 'wg0')
os.environ.setdefault('WG_NETWORK', '10.9.9.0/24')
import main
from modules import agent_registration as registration, agent_update as update
import version
import windows_package

NOW = version.number(version.VERSION)
NEXT = str(NOW + 1)


class ReleaseTests(unittest.TestCase):
    def test_what_the_page_offers(self):
        current_stable = str(NOW) if version.prerelease(version.VERSION) else ''
        for github, docker, offer, waiting in ((NOW, NOW, current_stable, ''), (NOW + 1, NOW + 1, str(NOW + 1), ''), (NOW + 1, NOW, current_stable, str(NOW + 1)),
                                               ('', NOW + 1, str(NOW + 1), ''), ('', '', '', ''), (NOW + 1, '', '', str(NOW + 1)), (NOW - 1, NOW - 1, '', '')):
            with patch.object(main.latest, 'look', lambda fresh: {'github': str(github), 'docker': str(docker), 'problem': ''}):
                view = main.release_view()
            self.assertEqual((view['offer'], view['waiting'], view['image']), (offer, waiting, 'lht99/wg-suite:' + offer if offer else ''), (github, docker))

    def test_windows_package_names_the_controller_but_holds_no_key(self):
        with zipfile.ZipFile(io.BytesIO(windows_package.build('vpn.example.com', 9555))) as z:
            self.assertEqual(json.loads(z.read('WG-Agent-Windows/controller.json')), {'controller': 'vpn.example.com', 'port': 9555})
            self.assertIn('WG-Agent-Windows/app/service.py', z.namelist())


class HandOverTests(unittest.TestCase):
    def setUp(self):
        self.secret, self.token = 'k' * 40, 't' * 43
        registration._SESSIONS[self.token] = ('10.9.9.2', 'key', int(time.time()) + 600)
        self.addCleanup(registration._SESSIONS.pop, self.token)
        for item in (patch.dict(os.environ, WG_AGENT_REGISTRATION_KEY=self.secret), patch.object(update, '_MADE', []), patch.object(update, 'VERSION', NEXT)):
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
        version, content = self.nas.fetch(self.agent, lambda req, *rest: json.loads(json.dumps(update.agent_update(req))))
        self.assertEqual((version, content), (NEXT, update.package()[0]))

    def test_changed_answers_are_refused(self):
        def changed(**change):
            return lambda req, *rest: dict(update.agent_update(req), **change)
        for change in ({'data': base64.b64encode(b'evil').decode()}, {'version': '999'}, {'mac': '0' * 64}, {'mac': None}):
            with self.assertRaises(self.nas.Failed, msg=change):
                self.nas.fetch(self.agent, changed(**change))
        kept = []

        def replay(req, *rest):  # A true answer to another question.
            kept.append(update.agent_update(req))
            return kept[0]
        self.nas.part(self.agent, 0, replay)
        with self.assertRaises(self.nas.Failed):
            self.nas.part(self.agent, 0, replay)

    def test_unsigned_and_older_are_refused(self):
        self.assertEqual(update.agent_update({'gateway_ip': '10.9.9.2', 'session_id': self.token})['status'], 'error')
        with patch.object(update, 'VERSION', '1'), self.assertRaises(self.nas.Failed):
            self.nas.fetch(self.agent, lambda req, *rest: update.agent_update(req))

    def test_a_nas_gets_no_program(self):
        with patch.object(update, 'session_of', lambda req, purpose: 'key'):
            self.assertEqual(update.agent_update({'package': 'suite', 'offset': 0, 'nonce': 'n'})['status'], 'error')

    def test_who_gets_the_button(self):
        docker = {'github': '', 'docker': str(NOW + 2), 'problem': ''}
        with patch.object(self.nas.latest, 'known', lambda: docker):
            self.assertFalse(self.nas.view(NEXT)['button'])  # A NAS.
            with patch.object(self.nas, 'windows', Mock(failure=lambda *a: '')):
                with patch.object(self.nas.latest, 'VERSION', version.VERSION + '-win'):
                    shown = self.nas.view(NEXT)
                    self.assertEqual((shown['button'], shown['version'], shown['vps_first']), (True, NEXT, False))
                    waiting = self.nas.view(version.VERSION)
                    self.assertEqual((waiting['button'], waiting['windows'], waiting['vps_first']), (False, True, True))
        self.assertRaises(ValueError, self.nas.start, self.agent, None, None)


if __name__ == '__main__':
    unittest.main()
