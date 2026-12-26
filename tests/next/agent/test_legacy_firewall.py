import unittest
import subprocess
import nas_legacy_firewall as legacy


class LegacyTests(unittest.TestCase):
    def test_reads_custom_chains_and_subnet(self):
        def run(args):
            if 'nat' in args:
                return ('-N DEFAULT_POSTROUTING\n'
                        '-A DEFAULT_POSTROUTING -s 100.100.100.0/24 -o eth0 -j MASQUERADE\n'
                        '-A DEFAULT_POSTROUTING -s 172.17.0.0/16 -j MASQUERADE\n')
            if 'filter' in args:
                return '-A CUSTOM_FORWARD -i wg5 -j ACCEPT\n'
            raise subprocess.CalledProcessError(1, args)
        result = legacy.read(run, 'wg5', '100.100.100.100')
        self.assertTrue(result['available'])
        self.assertEqual(len(result['rules']), 2)
        self.assertEqual(len(result['errors']), 2)

    def test_missing_backend(self):
        def run(args):
            raise FileNotFoundError()
        self.assertFalse(legacy.read(run, 'wg5', '100.100.100.100')['available'])
