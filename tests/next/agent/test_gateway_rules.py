import json
import os
import sys
from contextlib import nullcontext
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import nas_gateway_rules as rules


class RuleTests(unittest.TestCase):
    cfg = {'interface': 'wg5', 'wg_ip': '100.100.100.100'}
    table = 'wgagent_' + 'a' * 32

    def test_scope_and_validation(self):
        script = rules.spec(self.cfg, 'eth0', '100.100.100.0/24', self.table)
        self.assertIn('iifname "wg5" oifname "eth0" ip saddr 100.100.100.0/24', script)
        for source in ('0.0.0.0/0', '10.0.0.0/24', '100.100.100.1/24', 'bad'):
            with self.assertRaises(ValueError):
                rules.spec(self.cfg, 'eth0', source, self.table)
        with self.assertRaises(ValueError):
            rules.spec(self.cfg, 'eth0;reboot', '100.100.100.0/24', self.table)

    def test_write_requires_opt_in_and_active(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                rules.change(d, self.cfg, 'active', 'install', '100.100.100.0/24', 'INSTALL')
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {'NAS_GATEWAY_MANAGEMENT': '1'}):
            with self.assertRaises(ValueError):
                rules.change(d, self.cfg, 'shadow', 'install', '100.100.100.0/24', 'INSTALL')

    def test_install_and_delete_only_owned_table(self):
        calls = []
        def nft(args, script=None):
            calls.append((args, script))
            return ''
        snap = [{'table': {'name': self.table}}]
        lock_mock = (patch.dict(sys.modules, {'fcntl': SimpleNamespace(
            flock=lambda *args: None, LOCK_EX=1, LOCK_NB=2)}) if os.name == 'nt' else nullcontext())
        with lock_mock, tempfile.TemporaryDirectory() as d, \
             patch.dict(os.environ, {'NAS_GATEWAY_MANAGEMENT': '1'}), \
             patch.object(rules, 'prerequisites', return_value='eth0'), \
             patch.object(rules, 'verify_forward_route'), \
             patch.object(rules, 'external_review', return_value={'review_required': False}), \
             patch.object(rules.uuid, 'uuid4') as uid, \
             patch.object(rules, 'nft', side_effect=nft), \
             patch.object(rules, 'snapshot', return_value=snap):
            uid.return_value.hex = 'a' * 32
            rules.change(d, self.cfg, 'active', 'install', '100.100.100.0/24', 'INSTALL')
            self.assertTrue(rules.status(d)['verified'])
            with patch.object(rules, 'snapshot', return_value=[{'changed': True}]):
                with self.assertRaises(ValueError):
                    rules.change(d, self.cfg, 'active', 'delete', confirmation='DELETE')
            rules.change(d, self.cfg, 'active', 'delete', confirmation='DELETE')
            self.assertFalse((Path(d) / rules.JOURNAL).exists())
        self.assertEqual(calls[-1][1], 'delete table ip ' + self.table + '\n')
