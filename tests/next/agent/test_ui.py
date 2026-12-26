import unittest
from nas_console import page


class ViewTests(unittest.TestCase):
    def test_recent_logs_are_limited_and_newest_first(self):
        events = [(str(i), 'event-' + str(i)) for i in range(105)]
        body = page({'status': 'ok'}, [], events, False, 'active').decode()
        self.assertNotIn('event-4<', body)
        self.assertIn('event-5<', body)
        self.assertLess(body.index('event-104<'), body.index('event-103<'))
        self.assertIn('max-height:300px', body)

    def test_escapes_log_and_peer(self):
        body = page({}, [{'allowed_ips': '<script>'}], [('now', '<img>')], False, 'shadow').decode()
        self.assertIn('&lt;script&gt;', body)
        self.assertIn('&lt;img&gt;', body)
        self.assertIn('data-agent="debug"', body)
        self.assertNotIn('action="/cli"', body)
