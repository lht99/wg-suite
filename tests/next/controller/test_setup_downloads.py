"""Regression checks for binary setup downloads."""
from pathlib import Path
import unittest


class SetupDownloadTests(unittest.TestCase):
    source = (Path(__file__).resolve().parents[3] / 'app/next/controller/setup.html').read_text(encoding='utf-8')

    def test_binary_downloads_do_not_parse_success_as_json(self):
        for marker in ('/controller/api/backup', '/controller/api/windows-package'):
            start = self.source.index(marker)
            end = self.source.find('\n', start)
            line = self.source[start:end] + self.source[end:self.source.find('\n', end + 1)]
            self.assertIn('if (!r.ok)', line)
            self.assertLess(line.index('if (!r.ok)'), line.index('r.blob()'))
            self.assertIn('Phản hồi không hợp lệ', line)

    def test_import_state_still_parses_json(self):
        start = self.source.index('/controller/api/import-state')
        line = self.source[start:self.source.find('\n', start)]
        self.assertIn('await r.json()', line)
        self.assertIn('if (!r.ok)', line)


if __name__ == '__main__':
    unittest.main()
