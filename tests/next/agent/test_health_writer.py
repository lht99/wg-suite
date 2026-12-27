import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from health_writer import HealthWriter


class HealthTests(unittest.TestCase):
    def test_coalesce_and_immediate_changes(self):
        clock = [0]
        with tempfile.TemporaryDirectory() as tmp:
            writer = HealthWriter(tmp, lambda: clock[0], lambda: 1000 + clock[0])
            fields = {'status': 'ok', 'mode': 'active', 'max_age': 122}
            self.assertTrue(writer.write(fields))
            clock[0] = 2
            self.assertFalse(writer.write(fields))
            self.assertTrue(writer.write(dict(fields, status='error')))
            self.assertEqual(json.loads((Path(tmp) / 'health.json').read_text())['status'], 'error')
            clock[0] = 17
            self.assertTrue(writer.write(dict(fields, status='error')))

    def test_failed_write_retries(self):
        with tempfile.TemporaryDirectory() as tmp:
            writer = HealthWriter(tmp)
            with patch('health_writer.suite.put_in_place', side_effect=OSError):
                with self.assertRaises(OSError):
                    writer.write({'status': 'ok'})
            self.assertTrue(writer.write({'status': 'ok'}))
