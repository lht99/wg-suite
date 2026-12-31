"""Newer versions at GitHub and Docker Hub. No network."""
import unittest
from unittest.mock import patch

import latest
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
        if version.prerelease(version.VERSION):
            self.assertEqual(latest.offer(str(NOW), found(NOW))['version'], str(NOW))
        else:
            self.assertIsNone(latest.offer(str(NOW), found(NOW)))
        self.assertIsNone(latest.offer('', found('')))
        self.assertEqual(latest.offer(str(NOW), found(NOW + 1)), {'version': str(NOW + 1), 'image': 'lht99/wg-suite:%d' % (NOW + 1), 'windows': False, 'vps_first': True})
        self.assertFalse(latest.offer(str(NOW + 1), found(''))['vps_first'])  # Without Internet the Controller still tells.
        with patch.object(latest, 'VERSION', '%d-win' % NOW):
            self.assertTrue(latest.offer(str(NOW + 1), found(NOW))['windows'])

    def test_beta_is_not_offered_to_stable_agents(self):
        self.assertFalse(version.newer('beta138.1', '137'))
        self.assertTrue(version.newer('beta138.2-win', 'beta138.1-win'))
        self.assertTrue(version.newer('138', 'beta138.1'))
        self.assertFalse(version.newer('137', 'beta138.1'))
        self.assertIsNone(latest.offer('beta138.1', {'docker': '137'}))
        self.assertEqual(version.sync_version(), version.BETA_BASE if version.prerelease(version.VERSION) else version.VERSION)
        with patch.object(version, 'VERSION', 'beta138.1'):
            self.assertEqual(version.sync_version(), version.BETA_BASE)


if __name__ == '__main__':
    unittest.main()
