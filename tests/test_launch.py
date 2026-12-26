"""python -m unittest test_launch"""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / p) for p in ('app', 'app/common')]
import launch
import suite


class LaunchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        for item in (patch.object(suite, 'ROOT', self.state), patch.object(suite, 'hybrid', lambda: True), patch.object(launch, 'CONFIG', self.state / 'mounted.json'),
                     patch.object(launch, 'lan_address', lambda: '127.0.0.1'), patch.object(launch, 'usable', lambda a: a != '192.0.2.9')):
            item.start()
            self.addCleanup(item.stop)

    def start(self, **environ):
        mode, environment, record = launch.plan(environ)
        suite.write(record)
        return mode, environment

    def test_old_vps_stack_then_no_variables(self):
        (self.state / 'settings.json').write_text('{}')
        old = {'VPS_WEB_PORT': '18080', 'VPS_WEB_BIND': '127.0.0.1', 'VPS_WEB_HOSTS': 'a.example', 'ADMIN_HOST_ONLY_GATEWAYS': '100.100.100.3'}
        self.assertEqual(self.start(**old)[0], 'controller')
        mode, environment = self.start()
        self.assertEqual((mode, {k: environment[k] for k in old}), ('controller', old))

    def test_old_nas_stacks(self):
        (self.state / 'manager.json').write_text('{}')
        self.start(NAS_WEB_PORT='44350', NAS_WEB_BIND='127.0.0.1')
        mode, environment = self.start()
        self.assertEqual((mode, environment['NAS_WEB_PORT'], environment['NAS_WEB_BIND']), ('agent', '44350', '127.0.0.1'))
        self.assertNotIn('NAS_AGENT_MODE', environment)

    def test_oldest_nas_stack_keeps_active_mode(self):
        (self.state / 'mounted.json').write_text('{}')
        mode, environment = self.start(NAS_WEB_PORT='44344', NAS_WEB_BIND='127.0.0.1', NAS_AGENT_MODE='active')
        self.assertEqual((mode, environment['NAS_AGENT_MODE']), ('agent', 'active'))
        self.assertEqual(self.start()[1]['NAS_AGENT_MODE'], 'active')

    def test_new_names_replace_saved_values(self):
        self.start(WG_MODE='controller', VPS_WEB_PORT='1111')
        environment = self.start(WEB_PORT='2222')[1]
        self.assertEqual(environment['VPS_WEB_PORT'], '2222')
        self.assertNotIn('WEB_PORT', environment)

    def test_new_agent_finds_address_and_keeps_its_port(self):
        first = self.start(WG_MODE='agent')[1]
        self.assertEqual(first['NAS_WEB_BIND'], '127.0.0.1')
        self.assertEqual(self.start()[1]['NAS_WEB_PORT'], first['NAS_WEB_PORT'])
        self.assertNotIn('bind', launch.read_record()['settings'])  # A new LAN address is followed.

    def test_saved_address_that_left_the_machine(self):
        with self.assertRaisesRegex(SystemExit, '192.0.2.9'):
            self.start(WG_MODE='agent', NAS_WEB_BIND='192.0.2.9')
        suite.write({'version': 1, 'mode': 'agent', 'settings': {'bind': '192.0.2.9'}})
        self.assertEqual(self.start()[1]['NAS_WEB_BIND'], '127.0.0.1')

    def test_mode_chosen_on_the_page(self):
        suite.RESTART.clear()
        self.addCleanup(suite.RESTART.clear)
        stack = {'WG_MODE': 'controller', 'WEB_PORT': '1111'}
        with patch.object(suite, 'hybrid', lambda: False), patch.dict('os.environ', stack):
            self.assertEqual(self.start(**stack)[0], 'controller')
            (self.state / 'settings.json').write_text('{}')
            with self.assertRaises(suite.Refused):
                suite.change_mode({'mode': 'controller'})
            suite.change_mode({'mode': 'agent'})
            self.assertTrue(suite.RESTART.is_set())
            self.assertEqual(launch.read_record()['stop'], '')
            for _ in range(2):  # The stack still says controller.
                mode, environment = self.start(**stack)
                self.assertEqual((mode, Path(environment['NAS_STATE_DIR']), environment['NAS_WEB_PORT']), ('agent', self.state / 'mode-agent', '1111'))
            self.assertTrue(suite.status()['other_data'])
            suite.change_mode({'mode': 'controller'})  # Back to the first folder.
            mode, environment = self.start(**stack)
            self.assertEqual((mode, Path(environment['WG_STATE_DIR'])), ('controller', self.state))
            suite.change_mode({'mode': 'agent'})
            self.assertEqual(self.start(WG_MODE='agent')[0], 'agent')  # The stack was edited too.
            with self.assertRaises(SystemExit):
                self.start(**stack)
            self.assertEqual(suite.leftovers(launch.read_record()), [])

    def test_wrong_or_missing_mode_stops(self):
        for environ in ({}, {'WG_MODE': 'both'}):
            with self.assertRaises(SystemExit):
                launch.plan(environ)
        (self.state / 'manager.json').write_text('{}')
        with self.assertRaises(SystemExit):
            launch.plan({'WG_MODE': 'controller'})
        self.assertFalse((self.state / 'suite.json').exists())

    def test_old_data_runs_the_current_edition_and_new_data_the_next(self):
        self.start(WG_MODE='controller')
        self.assertEqual(suite.read()['edition'], 'next')
        (self.state / 'suite.json').unlink()
        (self.state / 'settings.json').write_text('{}')
        environment = self.start(VPS_WEB_PORT='1')[1]
        self.assertEqual((suite.read()['edition'], Path(environment['WG_STATE_DIR'])), ('current', self.state))

    def test_package_without_the_old_edition_uses_the_data_in_place(self):
        (self.state / 'settings.json').write_text('{}')
        self.start(VPS_WEB_PORT='1')
        with patch.object(suite, 'hybrid', lambda: False):
            environment = self.start()[1]
        self.assertEqual((suite.read()['edition'], Path(environment['WG_STATE_DIR'])), ('next', self.state))

    def test_switch_copies_again_and_a_failing_edition_falls_back(self):
        (self.state / 'settings.json').write_text('old')
        self.start(VPS_WEB_PORT='1')
        suite.make_copy()
        (self.state / 'settings.json').write_text('changed later')
        suite.write(dict(suite.read(), edition='next', folder='v2', copy_again=True, trial=suite.STARTS))
        for _ in range(suite.STARTS):
            environment = self.start()[1]
            self.assertEqual(Path(environment['WG_STATE_DIR']), self.state / 'v2')
            self.assertEqual((self.state / 'v2/settings.json').read_text(), 'changed later')
            (self.state / 'settings.json').write_text('only copied once')
        environment = self.start()[1]
        self.assertEqual((suite.read()['edition'], Path(environment['WG_STATE_DIR'])), ('current', self.state))
        self.assertIn('failed', suite.read())

    def test_failed_copy_keeps_the_current_edition(self):
        (self.state / 'settings.json').write_text('{}')
        self.start(VPS_WEB_PORT='1')
        suite.write(dict(suite.read(), edition='next', folder='v2', copy_again=True, trial=3))
        with patch.object(suite, 'make_copy', side_effect=OSError):
            self.start()
        self.assertEqual(suite.read()['edition'], 'current')
        self.assertNotIn('trial', suite.read())

    def test_restart_gets_the_stack_variables_back(self):
        environment = self.start(WG_MODE='agent')[1]
        self.assertEqual(set(json.loads(environment['WG_SUITE_ORIGINAL']).values()), {None})  # Found values are not taken for the stack's.

    def test_damaged_record_stops(self):
        (self.state / 'suite.json').write_text('{}')
        with self.assertRaises(SystemExit):
            launch.plan({'WG_MODE': 'agent'})


if __name__ == '__main__':
    unittest.main()
