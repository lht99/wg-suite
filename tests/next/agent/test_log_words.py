"""Every change of a parameter says whether it worked, for which device and with which value."""
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import nas_telemetry
from modules import planner, wg_apply
from test_revoke_sync import load_agent

KEY = 'A' * 43 + '='
OLD = {'public_key': KEY, 'allowed_ips': '10.9.9.3/32', 'endpoint': '203.0.113.7:1', 'persistent_keepalive': '2', 'latest_handshake': 0}


class LogTests(unittest.TestCase):
    def setUp(self):
        self.lines = []
        say = lambda event, data=None, level='info': level != 'debug' and self.lines.append(nas_telemetry.describe(event, data))
        for module in (planner, wg_apply):
            item = patch.object(module, 'log', say)
            item.start()
            self.addCleanup(item.stop)
        self.new = {'wg_ip': '10.9.9.3', 'name': 'Phone', 'public_key': KEY, 'allowed_ips': '10.9.9.3/32,192.168.5.0/24', 'endpoint': None, 'persistent_keepalive': 2}

    def test_trying_and_error_with_the_reason_of_wireguard(self):
        plan = planner.plan({KEY: OLD}, {KEY: self.new})
        self.assertIn('Đang đặt cho Phone (10.9.9.3): AllowedIPs 10.9.9.3/32 → 10.9.9.3/32, 192.168.5.0/24', self.lines[0])
        with patch.object(wg_apply.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'wg', stderr='Unable to modify interface: x\n')):
            self.assertEqual(wg_apply.apply('wgs0', plan)['failed'], [KEY])
        self.assertIn('LỖI: không đặt được tham số cho Phone (10.9.9.3): Unable to modify interface: x', self.lines[1])
        self.assertEqual(wg_apply.ERRORS, {KEY: 'Unable to modify interface: x'})

    def test_success_names_device_and_value(self):
        data = {'wg_ip': '10.9.9.3', 'name': 'Phone', 'allowed_ips': '10.9.9.3/32'}
        self.assertEqual(nas_telemetry.describe('PEER SYNCED', data), 'THÀNH CÔNG: đã thêm Phone (10.9.9.3), AllowedIPs 10.9.9.3/32.')
        self.assertIn('Phone (10.9.9.3) đang dùng AllowedIPs 10.9.9.3/32, 192.168.5.0/24', nas_telemetry.describe('PEER IP UPDATED', dict(data, old='10.9.9.3/32', new='192.168.5.0/24,10.9.9.3/32')))
        self.assertIn('THÀNH CÔNG', nas_telemetry.describe('CONTROLLER ENDPOINT', dict(data, endpoint='203.0.113.7:1')))
        self.assertEqual(nas_telemetry.describe('APPLY OK', {}), '')

    def test_a_peer_is_called_by_its_address_not_its_key(self):
        self.assertEqual(nas_telemetry.address('192.168.5.0/24, 10.9.9.3/32'), '10.9.9.3')
        self.assertEqual(nas_telemetry.address(''), 'chưa có IP')
        plan = planner.plan({KEY: OLD}, {}, remove_keys={KEY})
        with patch.object(wg_apply.subprocess, 'run', side_effect=OSError('x')):
            wg_apply.apply('wgs0', plan)
        self.assertEqual(self.lines[0], 'Đang gỡ 10.9.9.3.')
        self.assertIn('10.9.9.3', self.lines[1])
        self.assertNotIn(KEY[:8], ' '.join(self.lines))

    def test_modules_that_were_imported_first_use_the_present_receiver(self):
        from modules import controller, logger
        got = []
        self.addCleanup(logger.use, None)
        for receiver in (lambda *a: got.append(a), None):
            logger.use(receiver)
            controller.request_controller({'cmd': 'x'}, '127.0.0.1', 1, connect=lambda *a, **k: (_ for _ in ()).throw(ConnectionRefusedError('refused')))
        self.assertEqual([g[0] for g in got], ['TCP ERROR'])
        self.assertFalse(any(Path(logger.__file__).resolve().parents[1].glob('agent.log')))

    def test_reasons_go_to_a_controller_that_understands_them(self):
        agent = load_agent()
        agent.PROBLEMS['10.9.9.3'] = 'lý do'
        agent.other_problems = lambda: {'10.9.9.4': 'dải x'}
        agent._CONFLICTS = {'k': {'wg_ip': '10.9.9.5', 'route': 'r', 'owner': 'o'}}
        self.assertEqual(set(agent.problems()), {'10.9.9.3', '10.9.9.4', '10.9.9.5'})
        sent = []
        agent.request_controller = lambda request, *a: sent.append(request) or {'status': 'ok'}
        agent.observed_peers = lambda: []
        agent.cfg.update(controller='c', port=1)
        agent.SESSION.update(id='s', key='k')
        for version in ('93', '94'):
            agent.CONTROLLER['version'] = version
            agent.report_peer_status()
        self.assertEqual(['problems' in s for s in sent], [False, True])


if __name__ == '__main__':
    unittest.main()
