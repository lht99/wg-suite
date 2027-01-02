"""Controller web prefix and proxy boundaries."""
from email.message import Message
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
import main


class ControllerWebTests(TestCase):
    def handler(self, path, source='127.0.0.1', forwarded=None):
        h = main.Handler.__new__(main.Handler)
        h.path, h.command = path, 'GET'
        h.client_address = (source, 1234)
        h.connection = None
        h.headers = Message()
        h.headers['Host'] = 'localhost'
        if forwarded:
            h.headers['X-Forwarded-Proto'] = forwarded
        h.send = Mock()
        h.dispatch = Mock()
        return h

    def test_prefix_and_legacy_routes(self):
        h = self.handler('/controller/api/guide?x=1')
        h.web_request()
        self.assertEqual(h.path, '/api/guide?x=1')
        h.dispatch.assert_called_once()
        for path, target in [('/', '/controller/'), ('/share', '/controller/share'),
                             ('/settings', '/controller/settings'), ('/api/state', '/controller/api/state')]:
            h = self.handler(path)
            h.web_request()
            self.assertEqual(h.send.call_args.kwargs['headers'], [('Location', target)])
        h = self.handler('/agent/')
        h.web_request()
        self.assertEqual(h.send.call_args.args[0], 404)
        for path in ('/guide', '/ready'):
            h = self.handler(path)
            h.web_request()
            h.dispatch.assert_called_once()

    def test_secure_only_for_local_proxy(self):
        self.assertTrue(self.handler('/', forwarded='https').secure_web())
        self.assertFalse(self.handler('/', '192.0.2.2', 'https').secure_web())
        self.assertFalse(self.handler('/').secure_web())

    def test_origin_matches_scheme(self):
        h = self.handler('/controller/api/login', forwarded='https')
        h.headers['Origin'] = 'https://localhost'
        h.guard()
        h = self.handler('/controller/api/login', '192.0.2.2', 'https')
        h.headers['Origin'] = 'https://localhost'
        with self.assertRaises(main.admin_api.Problem):
            h.guard()

    def test_cloudflare_visitor_only_from_trusted_proxy(self):
        h = self.handler('/', '192.0.2.10')
        h.headers['Cf-Connecting-Ip'] = '198.51.100.9'
        self.assertEqual(h.visitor(), '192.0.2.10')
        with patch.dict(main.os.environ, {'VPS_WEB_TRUSTED_PROXIES': '192.0.2.10/32'}):
            self.assertEqual(h.visitor(), '198.51.100.9')
