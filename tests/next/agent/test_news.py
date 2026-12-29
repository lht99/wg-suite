"""A changed address reaches WireGuard at once."""
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from modules import planner, wg_apply

NOW = 1_800_000_000


def peer(**extra):
    return dict({'public_key': 'K', 'wg_ip': '10.8.0.2', 'endpoint': '9.9.9.9:2', 'allowed_ips': '10.8.0.2/32', 'persistent_keepalive': 2}, **extra)


class CallOutTests(unittest.TestCase):
    def commands(self, handshake, secret='(none)', fail='', keepalive=2):
        current = {'K': dict(peer(endpoint='9.9.9.9:1', persistent_keepalive=str(keepalive)), latest_handshake=handshake)}
        plan = planner.plan(current, {'K': peer(persistent_keepalive=keepalive)}, now=NOW, force_endpoint_keys={'K'})
        seen = []

        def run(cmd, **options):
            if cmd[1] == 'show':
                return SimpleNamespace(stdout='K\t%s\n' % secret)
            seen.append(' '.join(cmd[5:]))
            if fail and fail in seen[-1]:
                raise subprocess.CalledProcessError(1, cmd)
        with patch.object(wg_apply.subprocess, 'run', run):
            return seen, wg_apply.apply('wg0', plan)['status']

    def test_without_a_session_the_peer_starts_afresh(self):
        fresh = 'endpoint 9.9.9.9:2 allowed-ips 10.8.0.2/32 persistent-keepalive 2'
        for handshake in (0, NOW - 181):
            self.assertEqual(self.commands(handshake), (['remove', fresh], 'ok'))
        self.assertEqual(self.commands(0, fail='remove')[1], 'partial')

    def test_a_session_or_a_preshared_key_is_kept(self):
        kept = ['endpoint 9.9.9.9:2 allowed-ips 10.8.0.2/32 persistent-keepalive 0', 'persistent-keepalive 2']
        self.assertEqual(self.commands(NOW - 20)[0], kept)
        self.assertEqual(self.commands(0, secret='SECRET')[0], kept)
        self.assertEqual(self.commands(0, keepalive=0)[0], kept[:1])


class NewsTests(unittest.TestCase):
    def test_old_default_interval(self):
        import store
        for saved, used in ((5, 2), (1, 1), (30, 30)):
            with patch.object(store, 'setting', return_value={'sync_interval': saved}):
                self.assertEqual(store.load_config()['sync_interval'], used)

    def pushed_lists(self, agent):
        """The list that comes with the news is used once, only when it is signed, and never instead of a later one."""
        import hashlib
        import hmac
        import json

        def signed(req, made, key='k' * 64):
            payload = {'status': 'ok', 'gateway': req['gateway_ip'], 'peers': [], 'export_complete': True, 'made': made}
            body = {'protocol': 'ops4-agent-export-response-v3', 'request_nonce': req['nonce'], 'request_timestamp': req['timestamp'], 'response': payload}
            mac = hmac.new(key.encode(), json.dumps(body, sort_keys=True, separators=(',', ':')).encode(), hashlib.sha256).hexdigest()
            return dict(payload, response_auth={'version': 3, 'request_nonce': req['nonce'], 'request_timestamp': req['timestamp'], 'mac': mac})
        fetched, wanted = [], []

        def news(made, **wrong):
            def request(req, host, port, timeout):
                wanted.append(req.get('full'))
                return {'status': 'ok', 'version': 'N', 'export': signed(req, made, **wrong)}
            agent.wait_for_news('A', request)

        def fetch(req, host, port, timeout=10):
            fetched.append(1)
            return signed(req, 50.0)
        with patch.dict(agent.SESSION, id='s', key='k' * 64, expires=NOW * 2), patch.dict(agent.cfg, controller='c', port=1, wg_ip='10.8.0.1', export_protocol=3, registration={'enabled': True, 'role': 'gateway', 'key': 'm' * 40}), \
                patch.object(agent, 'request_controller', fetch), patch.object(agent, '_MADE', 0), patch.object(agent, '_PUSHED', None):
            news(10.0)
            self.assertEqual((agent.export_gateway()['made'], fetched), (10.0, []))
            self.assertEqual((agent.export_gateway()['made'], len(fetched)), (50.0, 1))  # Once.
            news(40.0)  # Made before the one that was fetched.
            self.assertEqual((agent.export_gateway()['made'], len(fetched)), (50.0, 2))
            news(60.0, key='x' * 64)
            self.assertEqual((agent.export_gateway()['made'], len(fetched)), (50.0, 3))
            news(60.0)
            with patch.dict(agent.SESSION, id='other'):
                self.assertEqual((agent.export_gateway()['made'], len(fetched)), (50.0, 4))
            self.assertEqual(wanted, [True] * 4)

    def test_answers(self):
        import store
        with patch.object(store, 'CANDIDATE', {'interface': 'wg0', 'wg_ip': '10.8.0.1'}):
            import gateway_agent as agent
        asked = []

        def ask(answer, known='A'):
            def request(req, host, port, timeout):
                asked.append((req['cmd'], req['version'], 'signature' in req, timeout > 20))
                return answer
            agent.WAKE.clear()
            return agent.wait_for_news(known, request), agent.WAKE.is_set()
        with patch.dict(agent.SESSION, id='s', key='k' * 64, expires=NOW * 2), patch.dict(agent.cfg, controller='c', port=1, wg_ip='10.8.0.1'):
            self.assertEqual(ask({'status': 'ok', 'version': 'B'}), (('B', 0.05), True))
            self.assertEqual(ask({'status': 'ok', 'version': 'A'}), (('A', 0.05), False))
            self.assertEqual(ask({'status': 'error', 'message': 'unsupported command'}), ((None, 5), False))
            self.assertEqual(ask({'status': 'error', 'message': 'timed out'}), ((None, 5), False))
            self.assertEqual(ask({}, None), ((None, 5), False))
            self.assertEqual(asked[0], ('agent_wait_v1', 'A', True, True))
        self.pushed_lists(agent)
        with patch.dict(agent.SESSION, id=None, key=None, expires=0):
            self.assertEqual(ask({'status': 'ok', 'version': 'B'}), ((None, 1), False))

    def test_version_sync_reuses_the_list_and_rejects_a_forgery(self):
        import gateway_agent as agent
        import hashlib
        import hmac
        import json
        secret = 'k' * 64

        def sign(payload, req, key=secret):
            body = {'protocol': 'ops4-agent-export-response-v3', 'request_nonce': req['nonce'],
                    'request_timestamp': req['timestamp'], 'response': payload}
            mac = hmac.new(key.encode(), json.dumps(body, sort_keys=True, separators=(',', ':')).encode(), hashlib.sha256).hexdigest()
            return dict(payload, response_auth={'version': 3, 'request_nonce': req['nonce'], 'request_timestamp': req['timestamp'], 'mac': mac})

        mode, known = ['full'], []

        def request(req, host, port, timeout=10):
            known.append(req.get('known'))
            if mode[0] == 'full':
                return sign({'status': 'ok', 'gateway': req['gateway_ip'], 'peers': [peer()], 'export_complete': True, 'made': 50.0, 'version': 'V' * 32}, req)
            key = ('x' * 64) if mode[0] == 'forged' else secret
            return sign({'status': 'ok', 'gateway': req['gateway_ip'], 'unchanged': True, 'version': 'V' * 32, 'watched': False}, req, key)
        with patch.dict(agent.SESSION, id='s', key=secret, expires=NOW * 2), patch.dict(agent.cfg, controller='c', port=1, wg_ip='10.8.0.1'), \
                patch.object(agent, 'request_controller', request), patch.object(agent, '_PUSHED', None), \
                patch.object(agent, '_LAST_EXPORT', None), patch.object(agent, '_VERSION', None):
            first = agent.export_gateway()
            self.assertEqual(([p['allowed_ips'] for p in first['peers']], known[-1]), (['10.8.0.2/32'], None))
            mode[0] = 'unchanged'
            again = agent.export_gateway()  # The Controller says unchanged; the agent reuses its cached list.
            self.assertEqual(([p['allowed_ips'] for p in again['peers']], known[-1]), (['10.8.0.2/32'], 'V' * 32))
            mode[0] = 'forged'
            bad = agent.export_gateway()  # A forged "unchanged" (wrong MAC) is rejected and the cache is dropped.
            self.assertIn('authentication', bad['message'])
            self.assertIsNone(agent._LAST_EXPORT)

    def test_register_falls_back_to_v2_against_an_old_controller(self):
        import gateway_agent as agent
        import hashlib
        import hmac
        cmds = []

        def request(payload, host, port, **kw):
            cmds.append(payload['cmd'])
            if payload['cmd'] == 'agent_register_v3':
                return {'status': 'error', 'message': 'unsupported command'}
            self.assertNotIn('eph', payload)  # The fallback offers no ephemeral.
            return {'status': 'ok', 'session_id': 's' * 40, 'session_expires': NOW * 2}
        with patch.dict(agent.SESSION, id=None, key=None, expires=0), \
                patch.dict(agent.cfg, controller='c', port=1, wg_ip='10.8.0.1', interface='wg0',
                           registration={'enabled': True, 'role': 'gateway', 'key': 'm' * 40}), \
                patch.object(agent, 'local_public_key', lambda: 'A' * 43 + '='), \
                patch.object(agent, 'registration_peers', lambda: []), \
                patch.object(agent, 'request_controller', request), patch.object(agent, 'signed_in', None):
            result = agent.register()
            self.assertEqual((result['status'], cmds), ('ok', ['agent_register_v3', 'agent_register_v2']))
            # No forward secrecy against an old Controller: the session falls back to the long-term key.
            self.assertEqual(agent.SESSION['key'],
                             hmac.new(('m' * 40).encode(), ('ops4-session:' + 's' * 40).encode(), hashlib.sha256).hexdigest())
