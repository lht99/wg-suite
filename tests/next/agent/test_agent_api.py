import io
import json
import unittest

import nas_agent_api as api


class Handler:
    def __init__(self, path, headers=None, body=b''):
        self.path = path
        self.headers = headers or {}
        self.rfile = io.BytesIO(body)
        self.wfile = io.BytesIO()
        self.code = None

    def send_response(self, code):
        self.code = code

    def send_header(self, *args):
        pass

    def end_headers(self):
        pass

    def result(self):
        return json.loads(self.wfile.getvalue())


class AgentApiTests(unittest.TestCase):
    def snapshot(self):
        return ({'status': 'ok'}, [{'allowed_ips': '10.0.0.2/32', 'controller': 'a',
                'wireguard': 'a', 'saved': 'a'}], [('1', 'old'), ('2', 'new')])

    def test_debug_logs_and_auth(self):
        h = Handler('/api/v1/agent/check', {'Authorization': 'Basic x'})
        api.get(h, 'Basic x', self.snapshot, lambda: False, 'active')
        self.assertEqual(h.result()['peers'][0]['comparison'], 'match')
        h = Handler('/api/v1/agent/logs?limit=1', {'Authorization': 'Basic x'})
        api.get(h, 'Basic x', self.snapshot, lambda: False, 'active')
        self.assertEqual(h.result()['events'], [['2', 'new']])
        h = Handler('/api/v1/agent/status')
        api.get(h, 'Basic x', self.snapshot, lambda: False, 'active')
        self.assertEqual(h.code, 401)

    def test_control_requires_csrf_origin_active_and_allowlist(self):
        body = b'{"action":"stop"}'
        headers = {'Authorization': 'Basic x', 'Host': 'nas', 'Origin': 'http://nas',
                   'X-CSRF-Token': api.CSRF, 'Content-Type': 'application/json',
                   'Content-Length': str(len(body))}
        calls = []
        for change, mode, expected in (({'Origin': 'http://other'}, 'active', 403),
                                       ({'X-CSRF-Token': ''}, 'active', 403),
                                       ({}, 'shadow', 403), ({}, 'active', 200)):
            h = Handler('/api/v1/agent/control', dict(headers, **change), body)
            api.post(h, 'Basic x', calls.append, mode)
            self.assertEqual(h.code, expected)
        self.assertEqual(calls, ['pause'])

    def test_invalid_log_limit_and_action(self):
        h = Handler('/api/v1/agent/logs?limit=101', {'Authorization': 'x'})
        api.get(h, 'x', self.snapshot, lambda: False, 'active')
        self.assertEqual(h.code, 400)
        body = b'{"action":"shell"}'
        h = Handler('/api/v1/agent/control', {'Authorization': 'x', 'X-CSRF-Token': api.CSRF,
                    'Content-Type': 'application/json', 'Content-Length': str(len(body))}, body)
        api.post(h, 'x', self.fail, 'active')
        self.assertEqual(h.code, 400)

    def test_bad_bodies_get_a_plain_answer(self):
        import nas_switch
        for body in (b'{', b'[]', b'null', b'{"action":[]}', b'{"action":{}}', b'{"action":null}', b'{"action":true}', b'\xff\xfe', b'{"action":"cancel","port":[1]}'):
            for post, path in ((lambda h: api.post(h, 'x', self.fail, 'active'), '/api/v1/agent/control'), (lambda h: nas_switch.post(h, 'x', nas_switch.Switch(set, self.fail)), '/settings/controller')):
                h = Handler(path, {'Authorization': 'x', 'X-CSRF-Token': api.CSRF, 'Content-Type': 'application/json', 'Content-Length': str(len(body))}, body)
                post(h)
                self.assertEqual(h.code, 400, (path, body))
                self.assertRegex(h.result()['error'], 'Dữ liệu|thao tác|Yêu cầu')

