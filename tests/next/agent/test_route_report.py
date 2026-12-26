"""AllowedIPs parsing and the peer status report, without WireGuard or network."""
import builtins
import importlib
import io
import json
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

K = ['A' * 43 + '=', 'B' * 43 + '=']
FIELDS = {'allowed-ips': K[0] + '\t100.100.100.5/32 10.0.0.0/8\n' + K[1] + '\t(none)\n',
          'latest-handshakes': K[0] + '\t7\n' + K[1] + '\t0\n', 'transfer': K[0] + '\t1\t2\n' + K[1] + '\t0\t0\n',
          'endpoints': '', 'persistent-keepalive': K[0] + '\t25\n'}
CFG = {'interface': 'wg5', 'wg_ip': '100.100.100.100', 'controller': 'c', 'port': 1,
       'registration': {'enabled': True, 'role': 'gateway', 'key': 'k' * 40}}


def load_agent():
    real = builtins.open
    def fake(name, *args, **kwargs):
        return io.StringIO(json.dumps(CFG)) if str(name).endswith('config.json') else real(name, *args, **kwargs)
    with patch.dict(sys.modules), patch('builtins.open', fake):
        sys.modules.pop('gateway_agent', None)
        return importlib.import_module('gateway_agent')


class RouteReportTests(unittest.TestCase):
    def setUp(self):
        self.agent = load_agent()
        self.agent.SESSION.update(id='s', key='sk', expires=2 ** 40)
        self.sent = []
        run = patch('subprocess.run', lambda cmd, **k: SimpleNamespace(stdout=FIELDS[cmd[-1]]))
        run.start(); self.addCleanup(run.stop)

    def controller(self, accepts):
        def request(req, host, port):
            self.sent.append(req)
            return {'status': 'ok' if accepts(any('allowed_ips' in p for p in req['peers'])) else 'error'}
        return patch.object(self.agent, 'request_controller', request)

    def test_several_cidrs_do_not_cause_endless_updates(self):
        current = self.agent.dump('wg5')[K[0]]
        desired = {'allowed_ips': '100.100.100.5/32,10.0.0.0/8', 'persistent_keepalive': 25}
        self.assertEqual(self.agent.compare_peer(current, desired), {})

    def test_reports_all_allowed_ips(self):
        with self.controller(lambda routes: True):
            self.assertTrue(self.agent.report_peer_status())
        self.assertEqual(self.sent[0]['peers'], [{'wg_ip': '100.100.100.5', 'handshake': 7, 'rx_bytes': 1,
                                                  'tx_bytes': 2, 'allowed_ips': '10.0.0.0/8,100.100.100.5/32'}])

    def test_old_controller_gets_old_format_then_retry(self):
        clock = [1000.0]
        with self.controller(lambda routes: not routes), patch.object(self.agent.time, 'monotonic', lambda: clock[0]):
            self.assertTrue(self.agent.report_peer_status()); self.assertEqual(len(self.sent), 2)
            self.assertNotEqual(self.sent[0]['nonce'], self.sent[1]['nonce'])
            self.agent.report_peer_status(); self.assertEqual(len(self.sent), 3)
            self.assertNotIn('allowed_ips', self.sent[-1]['peers'][0])
            clock[0] += 601
            self.agent.report_peer_status(); self.assertIn('allowed_ips', self.sent[3]['peers'][0])

    def test_other_failures_do_not_disable_routes(self):
        with self.controller(lambda routes: False):
            self.assertFalse(self.agent.report_peer_status())
        self.assertIsNone(self.agent._ROUTES_REJECTED_AT)
