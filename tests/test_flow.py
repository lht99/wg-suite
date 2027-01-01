"""Live speeds and totals."""
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app' / 'common'))
import flow


class FlowTests(unittest.TestCase):
    def test_link_evidence_and_independent_traffic(self):
        now = 1000
        for age in (31, 119):
            state = flow.link_state(now, {'handshake': now-age, 'ping': now-1})
            self.assertTrue(state['connected'])
            self.assertEqual(state['evidence_source'], 'ping')
            self.assertEqual(state['ping_interval'], 10)
        state = flow.link_state(now, {'handshake': now-119}, now-4, now-8)
        self.assertFalse(state['connected'])
        self.assertTrue(state['traffic_active'])
        for marks in ((now, None), (None, now), (now+1, now), (now-16, now)):
            self.assertFalse(flow.link_state(now, {'handshake': now-2}, *marks)['traffic_active'])
        expired = flow.link_state(now, {'handshake': now-46})
        self.assertFalse(expired['connected'])
        self.assertEqual(expired['ping_interval'], 60)
        self.assertTrue(flow.link_state(now, {'ping': now})['connected'])
        self.assertFalse(flow.link_state(now, {'keepalive': 0})['connected'])

    def test_staggered_traffic_keeps_light_for_a_minute(self):
        clock = [0]
        pair = [0, 0]
        meter = flow.Meter(lambda: {'A': tuple(pair)}, lambda: clock[0])
        self.assertFalse(meter.measure()['A'][4])
        for second in range(1, 61):
            clock[0] = second
            direction = second % 2
            pair[direction] += 1000 if direction else 1
            active = meter.measure()['A'][4]
            self.assertEqual(active, second >= 2)
        clock[0] = 75
        pair[1] += 1
        self.assertTrue(meter.measure()['A'][4])  # RX last changed at 60.
        clock[0] = 76
        self.assertFalse(meter.measure()['A'][4])

    def test_peer_link_staggered_rates_and_expiry(self):
        for second in range(61):
            rates = (1000, 0) if second % 2 else (0, 1)
            link = flow.peer_link(1000 + second, 0, None, 'traffic-test', 'peer', rates=rates)
            self.assertEqual(link['traffic_active'], second >= 1)
            self.assertFalse(link['connected'])
        self.assertFalse(flow.peer_link(1076, 0, None, 'traffic-test', 'peer', rates=(0, 1))['traffic_active'])

    def test_internet_evidence_is_bound_to_exit_and_source(self):
        flow.note_link('client-a', 'exit-a', 1000, 'internet')
        self.assertTrue(flow.peer_link(1001, 0, None, 'client-a', 'exit-a')['connected'])
        self.assertFalse(flow.peer_link(1001, 0, None, 'client-a', 'exit-b')['connected'])
        self.assertFalse(flow.peer_link(1001, 0, None, 'client-b', 'exit-a')['connected'])

    def meter(self, steps):
        """steps: (seconds that the command takes, seconds until the next one, answer)"""
        now, left = [0.0], list(steps)

        def read():
            taken, pause, answer = left.pop(0)
            now[0] += taken
            read.pause = pause
            return answer
        meter = flow.Meter(read, lambda: now[0])

        def measure():
            result = meter.measure()
            now[0] += read.pause
            return result
        return measure

    def test_speed_uses_the_time_of_the_reading(self):
        measure = self.meter([(0, 1, {'A': (0, 0)}), (0, 3, {'A': (1000, 500)}), (0, 1, {'A': (4000, 2000)})])
        self.assertEqual(measure(), {'A': [0, 0, None, None, False]})
        self.assertEqual(measure(), {'A': [1000, 500, 1000, 500, True]})
        self.assertEqual(measure(), {'A': [4000, 2000, 1000, 500, True]})  # A late round is no faster and no slower.

    def test_a_counter_that_starts_again(self):
        measure = self.meter([(0, 1, {'A': (9000, 9000)}), (0, 1, {'A': (100, 50)}), (0, 1, {'A': (300, 150), 'B': (7, 7)})])
        measure()
        self.assertEqual(measure()['A'], [100, 50, None, None, False])
        self.assertEqual(measure(), {'A': [300, 150, 200, 100, True], 'B': [7, 7, None, None, False]})

    def test_reading(self):
        with patch.object(flow.subprocess, 'run', return_value=SimpleNamespace(stdout='K1=\t10\t20\nK2=\t0\t0\n')):
            self.assertEqual(flow.transfer('wg0'), {'K1=': (10, 20), 'K2=': (0, 0)})

    def test_an_interface_that_is_off_and_a_page_that_closes(self):
        class Wire(io.BytesIO):
            def flush(self):
                if self.getvalue().count(b'data:') == 2:
                    raise ConnectionResetError
        handler = SimpleNamespace(wfile=Wire(), server=None, send_response=lambda code: None, send_header=lambda *a: None, end_headers=lambda: None)

        def broken():
            raise OSError
        with patch.object(flow.time, 'sleep', lambda s: None):
            for _ in range(30):  # Every place is given back.
                handler.wfile = Wire()
                flow.stream(handler, broken, lambda counted: {'vps': counted})
        self.assertEqual([json.loads(l[6:]) for l in handler.wfile.getvalue().decode().splitlines() if l.startswith('data')], [{'vps': {}}] * 2)


if __name__ == '__main__':
    unittest.main()
