import ipaddress
import time
import unittest
from unittest.mock import patch

from modules import p2p_links as p


class LinkTests(unittest.TestCase):
    def test_only_fresh_unambiguous_tunnel_peers(self):
        now = int(time.time())
        live = {
            'a': {'latest_handshake': now, 'allowed_ips': '10.8.0.2/32,0.0.0.0/0'},
            'b': {'latest_handshake': now - 151, 'allowed_ips': '10.8.0.3/32'},
            'c': {'latest_handshake': now, 'allowed_ips': '8.8.8.8/32'},
            'd': {'latest_handshake': now, 'allowed_ips': '10.8.0.4/32,10.8.0.5/32'}}
        self.assertEqual(p.direct(live, ipaddress.ip_network('10.8.0.0/24'), now), [('10.8.0.2', now)])

    def test_report_ack_and_sparse_heartbeat(self):
        p.SAMPLES.clear()
        self.addCleanup(p.SAMPLES.clear)
        with patch.object(p, 'sample'):
            first = p.report('wg0', '10.8.0.0/24', 'source')['p2p_report']
            self.assertEqual(p.report('wg0', '10.8.0.0/24', 'source')['p2p_report']['id'], first['id'])
            p.ack('source', first['id'])
            self.assertNotIn('p2p_report', p.report('wg0', '10.8.0.0/24', 'source'))
