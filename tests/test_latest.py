"""Newer versions at GitHub and Docker Hub. No network."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import latest
import launch
import version

NOW = version.number(version.VERSION)


class LatestTests(unittest.TestCase):
    def setUp(self):
        latest._LAST.clear()
        self.addCleanup(latest._LAST.clear)
        self.asked, self.clock = [], 0
        self.answers = {latest.GITHUB: {'tag_name': 'v104'}, latest.DOCKER: {'results': [{'name': n} for n in ('latest', '99', '104', 'dev-200', '103')]}}

    def look(self, fresh=False):
        def ask(url):
            self.asked.append(url)
            if isinstance(self.answers[url], Exception):
                raise self.answers[url]
            return self.answers[url]
        return latest.look(fresh, ask, lambda: self.clock)

    def test_numbers_and_how_often_it_asks(self):
        self.assertEqual(self.look(), {'github': '104', 'docker': '104', 'problem': ''})
        self.clock = 3600
        self.look()
        self.assertEqual(len(self.asked), 2)
        self.look(True)
        self.look(True)  # Pressed twice.
        self.assertEqual(len(self.asked), 4)
        self.clock += latest.AGAIN
        self.look()
        self.assertEqual(len(self.asked), 6)

    def test_trouble_is_said_and_tried_again_sooner(self):
        for bad in (OSError(), ValueError()):
            self.answers[latest.GITHUB] = bad
            self.clock += latest.AGAIN
            found = self.look()
            self.assertEqual((found['github'], found['docker']), ('', '104'))
            self.assertIn('GitHub', found['problem'])
            self.assertNotIn('Docker', found['problem'])
        for strange in ({}, [], {'tag_name': 'nightly'}, {'tag_name': None}):
            self.answers[latest.GITHUB] = strange
            self.clock += latest.AFTER_TROUBLE
            self.assertEqual(self.look()['github'], '')
        self.answers = {latest.GITHUB: OSError(), latest.DOCKER: {'results': []}}
        self.clock += latest.AFTER_TROUBLE
        self.assertIn('GitHub và Docker Hub', self.look()['problem'])

    def test_what_an_agent_is_offered(self):
        found = lambda n: {'github': '', 'docker': str(n), 'problem': ''}
        self.assertIsNone(latest.offer(str(NOW), found(NOW)))
        self.assertIsNone(latest.offer('', found('')))
        self.assertEqual(latest.offer(str(NOW), found(NOW + 1)), {'version': str(NOW + 1), 'image': 'lht99/wg-suite:%d' % (NOW + 1), 'windows': False, 'vps_first': True})
        self.assertFalse(latest.offer(str(NOW + 1), found(''))['vps_first'])  # Without Internet the Controller still tells.
        with patch.object(latest, 'VERSION', '%d-win' % NOW):
            self.assertTrue(latest.offer(str(NOW + 1), found(NOW))['windows'])

    def test_fetched_programs_are_removed_and_nothing_else(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            for part in ('program/v101/app/a.py', 'source/wg-suite-v101.tgz', 'next/source/wg-suite-v102.tgz', 'next/source/mine.txt', 'wireguard/wgs0.conf'):
                (root / part).parent.mkdir(parents=True, exist_ok=True)
                (root / part).write_text('x')
            launch.drop_fetched({root, root / 'next', root / ''})
            self.assertEqual(sorted(p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()), ['next/source/mine.txt', 'wireguard/wgs0.conf'])
            self.assertFalse((root / 'source').exists())


if __name__ == '__main__':
    unittest.main()
