"""What the page says about newer versions, and the package for Windows. No network."""
import io
import json
import os
import unittest
from unittest.mock import patch
import zipfile

os.environ.setdefault('WG_INTERFACE', 'wg0')
os.environ.setdefault('WG_NETWORK', '10.9.9.0/24')
import main
import version
import windows_package

NOW = version.number(version.VERSION)


class ReleaseTests(unittest.TestCase):
    def test_what_the_page_offers(self):
        for github, docker, offer, waiting in ((NOW, NOW, '', ''), (NOW + 1, NOW + 1, str(NOW + 1), ''), (NOW + 1, NOW, '', str(NOW + 1)),
                                               ('', NOW + 1, str(NOW + 1), ''), ('', '', '', ''), (NOW + 1, '', '', str(NOW + 1)), (NOW - 1, NOW - 1, '', '')):
            with patch.object(main.latest, 'look', lambda fresh: {'github': str(github), 'docker': str(docker), 'problem': ''}):
                view = main.release_view()
            self.assertEqual((view['offer'], view['waiting'], view['image']), (offer, waiting, 'lht99/wg-suite:' + offer if offer else ''), (github, docker))

    def test_windows_package_names_the_controller_but_holds_no_key(self):
        with zipfile.ZipFile(io.BytesIO(windows_package.build('vpn.example.com', 9555))) as z:
            self.assertEqual(json.loads(z.read('WG-Agent-Windows/controller.json')), {'controller': 'vpn.example.com', 'port': 9555})
            self.assertIn('WG-Agent-Windows/app/service.py', z.namelist())


if __name__ == '__main__':
    unittest.main()
