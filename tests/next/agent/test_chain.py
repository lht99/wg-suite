import threading
import unittest
import nas_chain
from nas_console import page

NOW = 1000
STATE = {'status': 'ok', 'updated_at': 995, 'max_age': 120, 'interface': 'wg5',
         'server_connection': {'attempt': 998, 'success': 998, 'ok': True, 'max_age': 120}}
GOOD = ('wireguard_identity', 'ipv4_forward', 'default_egress', 'wireguard_routes', 'iptables-legacy')


def report(failed=(), **audit):
    return {'checks': [{'name': n, 'ok': n not in failed} for n in GOOD],
            'forward_audit': {'egress': 'eth0', 'errors': [], 'routes': [{'source': '100.100.100.5', 'matches': True}], **audit}}


def levels(state=STATE, peers=(), paused=False, rep=None, inspected=True):
    return [i['level'] for i in nas_chain.links(state, list(peers) if peers is not None else {'error': 'X'},
                                                paused, rep or report(), inspected, NOW)]


class ChainTests(unittest.TestCase):
    def test_healthy_chain_never_claims_firewall_works(self):
        self.assertEqual(levels(), ['ok', 'ok', 'ok', 'ok', 'unknown'])

    def test_each_break_is_located(self):
        lost = {**STATE, 'server_connection': {'attempt': 998, 'success': 500, 'ok': False}}
        self.assertEqual(levels(lost)[0], 'bad')
        self.assertEqual(levels({**STATE, 'status': 'error'})[1], 'bad')
        self.assertEqual(levels({**STATE, 'updated_at': 1})[1], 'bad')
        self.assertEqual(levels(peers=None)[2], 'bad')
        self.assertEqual(levels(rep=report(['wireguard_identity']))[2], 'warn')
        self.assertEqual(levels(rep=report(['ipv4_forward']))[3], 'bad')
        self.assertEqual(levels(rep=report(['default_egress']))[3], 'bad')
        self.assertEqual(levels(rep=report(routes=[{'source': '100.100.100.5', 'matches': False}]))[3], 'warn')
        self.assertEqual(levels(rep=report(['iptables-legacy']))[4], 'warn')

    def test_pause_is_not_reported_as_connection_failure(self):
        self.assertEqual(levels(paused=True)[:2], ['unknown', 'warn'])

    def test_missing_report_is_unknown(self):
        items = nas_chain.links(STATE, [], False, None, False, NOW)
        self.assertEqual([i['level'] for i in items[3:]], ['unknown', 'unknown'])
        self.assertIn('Đang kiểm tra', items[3]['text'])

    def test_render_escapes_and_names_first_break(self):
        html = nas_chain.render([{'name': '<x>', 'level': 'warn', 'text': '<img>'}, {'name': 'b', 'level': 'bad', 'text': ''}])
        self.assertNotIn('<img>', html)
        self.assertIn('Kiểm tra trước: b', html)

    def test_inspector_runs_once_in_background(self):
        calls, gate, clock = [], threading.Event(), [0.0]
        def inspect():
            calls.append(1); gate.wait(5); return {'checks': []}
        inspector = nas_chain.Inspector(inspect, ttl=60, clock=lambda: clock[0])
        self.assertEqual(inspector.get(), (None, None)); inspector.get()
        gate.set()
        for _ in range(500):
            if inspector.get()[1] is not None:
                break
            threading.Event().wait(.01)
        self.assertEqual(inspector.get()[0], {'checks': []})
        self.assertEqual(len(calls), 1)
        clock[0] = 61; inspector.get()
        self.assertTrue(inspector.running or len(calls) == 2)

    def test_overview_shows_chain_and_all_controls(self):
        html = page(STATE, [], [], False, 'active').decode()
        self.assertIn('id="live-chain"', html)
        for action in ('start', 'stop', 'restart', 'status', 'debug'):
            self.assertEqual(html.count('data-agent="' + action + '"'), 1)
