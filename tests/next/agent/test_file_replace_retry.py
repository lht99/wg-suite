import unittest
from unittest.mock import patch

import modules.state as state


class FileReplaceRetryTests(unittest.TestCase):
    def test_retries_a_temporary_windows_lock(self):
        calls = []

        def replace(source, target):
            calls.append((source, target))
            if len(calls) < 3:
                raise PermissionError('locked')

        with patch.object(state.os, 'replace', replace), patch.object(state.time, 'sleep'):
            state.replace_retry('a', 'b')
        self.assertEqual(len(calls), 3)

    def test_reports_a_lock_that_does_not_clear(self):
        with patch.object(state.os, 'replace', side_effect=PermissionError('locked')), patch.object(state.time, 'sleep'):
            with self.assertRaisesRegex(OSError, 'file bị khóa'):
                state.replace_retry('a', 'b')


if __name__ == '__main__':
    unittest.main()
