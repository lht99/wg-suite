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
            self.assertEqual(ask({'status': 'ok', 'version': 'B'}), (('B', 0.2), True))
            self.assertEqual(ask({'status': 'ok', 'version': 'A'}), (('A', 0.2), False))
            self.assertEqual(ask({'status': 'error', 'message': 'unsupported command'}), ((None, 600), False))
            self.assertEqual(ask({'status': 'error', 'message': 'timed out'}), ((None, 5), False))
            self.assertEqual(ask({}, None), ((None, 5), False))
            self.assertEqual(asked[0], ('agent_wait_v1', 'A', True, True))
        with patch.dict(agent.SESSION, id=None, key=None, expires=0):
            self.assertEqual(ask({'status': 'ok', 'version': 'B'}), ((None, 1), False))
