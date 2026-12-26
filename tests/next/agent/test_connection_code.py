import unittest
from unittest.mock import patch

import connection_code as code
import nas_setup


class CodeTests(unittest.TestCase):
    def test_round_trip_and_damage(self):
        text = code.encode('vpn.example', 9000, 'k' * 44)
        self.assertEqual(code.decode(' ' + text[:20] + '\n' + text[20:]), ('vpn.example', 9000, 'k' * 44))
        for bad in (text[:-9], 'WGS1.', 'hello', text + '!', 'WGS1.W10'):
            with self.assertRaises((ValueError, TypeError)):
                code.decode(bad)

    def test_fills_the_form_without_returning_the_key(self):
        with patch.dict(nas_setup.DRAFT, {'interface': 'wg5', 'registration': {'role': 'dual', 'key': 'o' * 40}}, clear=True):
            draft = nas_setup.do_import(code.encode('192.0.2.1', 9001, 'n' * 40).encode())
            self.assertEqual((draft['controller'], draft['port'], draft['interface'], draft['role'], draft['has_key']), ('192.0.2.1', 9001, 'wg5', 'dual', True))
            self.assertNotIn('n' * 40, str(draft))
            self.assertEqual(nas_setup.DRAFT['registration']['key'], 'n' * 40)
            with self.assertRaises(nas_setup.Invalid):
                nas_setup.do_import(b'WGS1.abc')
