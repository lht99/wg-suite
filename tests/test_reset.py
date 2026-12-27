"""A forgotten password: a new one is printed, and it works on both kinds of pages."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

import reset_password as reset


class ResetTests(unittest.TestCase):
    def run_it(self, root, record):
        out = io.StringIO()
        with patch.object(reset.suite, 'ROOT', root), patch.object(reset.suite, 'read', lambda: record), patch.dict(os.environ, WG_AGENT_STATE=str(root)), redirect_stdout(out):
            reset.main()
        return re.search(r'Mật khẩu: +(\S+)', out.getvalue())[1]

    def test_new_password(self):
        for mode, name, folder in (('controller', 'settings.json', 'v2'), ('agent', 'manager.json', '')):
            if os.name == 'nt' and mode == 'controller':
                continue  # There is only the agent.
            with self.subTest(mode), tempfile.TemporaryDirectory() as root:
                path = Path(root) / folder / name
                path.parent.mkdir(exist_ok=True)
                path.write_text(json.dumps({'version': 1, 'key': 'stays', 'auth': {'username': 'admin', 'salt': '00' * 16, 'hash': 'x', 'totp': 'ABC'}}))
                word = self.run_it(Path(root), {'mode': mode, 'folder': folder})
                after = json.loads(path.read_text())
                self.assertEqual((after['key'], after['auth']['username'], 'totp' in after['auth'], after['auth']['hash']), ('stays', 'admin', False, reset.derive(word, after['auth']['salt'])))
                self.assertGreaterEqual(len(word), 15)
                self.assertEqual([p.name for p in path.parent.iterdir()], [name])

    def test_nothing_there(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(SystemExit):
                self.run_it(Path(root), {'mode': 'agent'})
            (Path(root) / 'manager.json').write_text('{damaged')
            with self.assertRaises(SystemExit):
                self.run_it(Path(root), {'mode': 'agent'})
            self.assertEqual((Path(root) / 'manager.json').read_text(), '{damaged')


if __name__ == '__main__':
    unittest.main()
