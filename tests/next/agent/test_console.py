import unittest
from nas_console import page


class ConsoleTests(unittest.TestCase):
    def test_escapes_peer_data(self):
        body = page({'status': 'ok'}, [{'endpoint': '<script>'}], [], False, 'shadow').decode()
        self.assertIn('&lt;script&gt;', body)
        self.assertIn('/api/v1/agent/', body)
        self.assertNotIn('action="/cli"', body)
        self.assertIn('data-agent="debug"', body)

    def test_pause_display(self):
        body = page({}, [], [], True, 'active').decode()
        self.assertIn('Tạm dừng', body)
        self.assertIn('Tiếp tục sync', body)

    def test_install_link_hidden(self):
        body = page({}, [], [], False, 'active', install_enabled=False).decode()
        self.assertNotIn('href="/install"', body)
