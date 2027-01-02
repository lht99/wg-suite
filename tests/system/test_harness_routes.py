"""Route-prefix regression checks for compatibility baselines."""
from pathlib import Path
import tempfile
import unittest

import harness


class HarnessRouteTests(unittest.TestCase):
    def write_version(self, root, relative, value):
        path = Path(root) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("VERSION = '%s'\n" % value, encoding='utf-8')
        return path.parent.parent.parent

    def test_baseline_before_and_from_146(self):
        with tempfile.TemporaryDirectory() as folder:
            old = self.write_version(folder, 'old/app/common/version.py', '145')
            new = self.write_version(folder, 'new/app/common/version.py', '146')
            win = self.write_version(folder, 'win/windows/app/version.py', 'beta146.2-win')
            self.assertFalse(harness.System._one_port_source(old, False))
            self.assertTrue(harness.System._one_port_source(new, False))
            self.assertTrue(harness.System._one_port_source(win, True))


if __name__ == '__main__':
    unittest.main()
