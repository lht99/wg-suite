"""The two scripts the user sees in a console window. They are only read here, never run."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ConsoleTests(unittest.TestCase):
    def test_vietnamese_text_is_readable(self):
        for name in ('Install', 'Uninstall'):
            script, starter = (ROOT / (name + '.ps1')).read_bytes(), (ROOT / (name + '.cmd')).read_bytes()
            self.assertTrue(script.startswith(b'\xef\xbb\xbf'))  # Without it PowerShell 5 reads another alphabet.
            self.assertLess(script.index(b'\nSet-ConsoleText'), script.index(b'Write-Host $_.Exception'))
            self.assertFalse(starter.startswith(b'\xef\xbb\xbf'))  # cmd.exe would take it for a command.
            before, _, after = starter.partition(b'chcp 65001')
            self.assertTrue(after and before.isascii())
            self.assertEqual(starter.count(b'\n'), starter.count(b'\r\n'))
            starter.decode('utf-8')


if __name__ == '__main__':
    unittest.main()
