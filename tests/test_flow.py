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
        self.assertEqual(measure(), {'A': [0, 0, None, None]})
        self.assertEqual(measure(), {'A': [1000, 500, 1000, 500]})
        self.assertEqual(measure(), {'A': [4000, 2000, 1000, 500]})  # A late round is no faster and no slower.

    def test_a_counter_that_starts_again(self):
        measure = self.meter([(0, 1, {'A': (9000, 9000)}), (0, 1, {'A': (100, 50)}), (0, 1, {'A': (300, 150), 'B': (7, 7)})])
        measure()
        self.assertEqual(measure()['A'], [100, 50, None, None])
        self.assertEqual(measure(), {'A': [300, 150, 200, 100], 'B': [7, 7, None, None]})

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
