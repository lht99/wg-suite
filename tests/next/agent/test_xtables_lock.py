import os
import unittest
from unittest.mock import patch
import nas_gateway_check


class LockTests(unittest.TestCase):
    def test_read_uses_writable_lock(self):
        with patch.object(nas_gateway_check.subprocess, 'run') as run:
            run.return_value.stdout = '-N DEFAULT_POSTROUTING'
            nas_gateway_check.run(['iptables-legacy', '-t', 'nat', '-S'])
            self.assertEqual(run.call_args.kwargs['env']['XTABLES_LOCKFILE'],
                             '/tmp/wgagent-xtables.lock')

    def test_ip_commands_keep_default_environment(self):
        with patch.object(nas_gateway_check.subprocess, 'run') as run:
            nas_gateway_check.run(['ip', '-j', '-4', 'rule', 'show'])
            self.assertIsNone(run.call_args.kwargs['env'])
