import tempfile
import unittest
from pathlib import Path

import nas_telemetry as telemetry
import nas_tabs
import nas_traffic_view as view


def peer(rx, tx, endpoint):
    return {'transfer_rx': rx, 'transfer_tx': tx, 'endpoint': endpoint}


class TelemetryTests(unittest.TestCase):
    def test_rates_and_endpoint_change(self):
        t = telemetry.Traffic()
        rates, changes = t.sample({'p': peer(100, 200, '1.1.1.1:42')}, 10)
        self.assertIsNone(rates['p']['rx_bps'])
        rates, changes = t.sample({'p': peer(300, 250, '2.2.2.2:42')}, 15)
        self.assertEqual(rates['p'], {'rx_bps': 40, 'tx_bps': 10})
        self.assertEqual(changes, [('p', '1.1.1.1:42', '2.2.2.2:42')])
        rates, _ = t.sample({'p': peer(1, 2, '2.2.2.2:42')}, 20)
        self.assertIsNone(rates['p']['rx_bps'])

    def test_journal_persists_and_limits(self):
        with tempfile.TemporaryDirectory() as d:
            log = telemetry.Journal(d, max_bytes=100)
            for i in range(110):
                log.add('event ' + str(i))
            self.assertEqual(len(log.snapshot()), 100)
            self.assertTrue(Path(d, 'agent-events.jsonl.1').exists())
            self.assertEqual(telemetry.Journal(d).snapshot()[-1][1], 'event 109')

    def test_sensitive_data_is_not_logged(self):
        self.assertEqual(telemetry.describe('REGISTER ERROR', {'key': 'secret'}), 'Chưa đăng nhập được Controller. Agent tự thử lại.')
        self.assertIn('từ chối kết nối', telemetry.describe('EXPORT ERROR', {'status': 'error', 'message': '[Errno 111] Connection refused'}))
        self.assertIn('không trả lời', telemetry.describe('SYNC ERROR', "TimeoutError('timed out')"))
        self.assertEqual(telemetry.describe('TCP ERROR', 'x'), '')
        self.assertIsNone(telemetry.endpoint('secret'))

    def test_tabs_and_speed(self):
        body = nas_tabs.render('/?tab=gateway').decode()
        self.assertIn('src="/gateway"', body)
        self.assertIn('src="/console"', nas_tabs.render('/?tab=//evil').decode())
        self.assertEqual(view.speed(1024), '1.0 KB/s')
        self.assertIn('peer-traffic lit active', view.indicator({'connected': True, 'rx_bps': 1, 'tx_bps': 1}))
        self.assertIn('peer-traffic lit active', view.indicator({'connected': True, 'tx_bps': 1}))
        self.assertIn('peer-traffic lit active', view.indicator({'connected': True, 'rx_bps': 1}))
        self.assertNotIn('active', view.indicator({'rx_bps': 1}))
