import base64
import ipaddress
import unittest

from modules.endpoint_discovery import Catalog, address, observe

# Globally routable test literals are generated without storing device addresses.
PUBLIC = str(ipaddress.IPv4Address(0x08080404)) + ':51820'
OTHER = str(ipaddress.IPv4Address(0x01000001)) + ':51821'
KEY = base64.b64encode(bytes(range(32))).decode()


class EndpointTests(unittest.TestCase):
    def catalog(self, direct=None, reports=None, grants=None):
        return Catalog(1000, {'a': 'ka', 'b': 'kb', 'c': 'kc'}, grants if grants is not None else
                       {('a', 'b'), ('c', 'b')}, direct or {}, reports or {})

    def report(self, at=980, key='kb', reporter='kc', endpoint=OTHER):
        return {'c': {'reporter_key': reporter, 'endpoint_evidence': {
            'b': {'public_key': key, 'at': at, 'endpoint': endpoint}}}}

    def test_vps_then_agent_then_expired(self):
        direct = {'kb': {'endpoint': PUBLIC, 'handshake': 990}}
        self.assertEqual(self.catalog(direct, self.report()).select('a', 'b')['endpoint_source'], 'handshake_vps')
        direct['kb']['handshake'] = 600
        self.assertEqual(self.catalog(direct, self.report()).select('a', 'b')['endpoint_source'], 'p2p_agent')
        self.assertEqual(self.catalog(direct, self.report(at=600)).select('a', 'b'), {})

    def test_permissions_and_identity(self):
        self.assertEqual(self.catalog(reports=self.report(key='wrong')).select('a', 'b'), {})
        self.assertEqual(self.catalog(reports=self.report(reporter='wrong')).select('a', 'b'), {})
        self.assertEqual(self.catalog(reports=self.report(), grants={('a', 'b')}).select('a', 'b'), {})
        self.assertEqual(self.catalog(reports=self.report()).select('unknown', 'b'), {})

    def test_private_never_public(self):
        local = '192.168.4.5:51820'
        self.assertFalse(address(local))
        self.assertEqual(self.catalog(reports=self.report(endpoint=local)).select('a', 'b'), {})
        cat = self.catalog({'ka': {'endpoint': PUBLIC, 'handshake': 990},
                            'kc': {'endpoint': PUBLIC, 'handshake': 990}}, self.report(endpoint=local))
        cat.lans = {'ka': ['192.168.4.2/24'], 'kc': ['192.168.4.3/24']}
        self.assertEqual(cat.select('a', 'b')['endpoint_source'], 'lan')
        cat.lans['ka'] = ['192.168.8.2/24']
        self.assertNotEqual(cat.select('a', 'b').get('endpoint'), local)

    def test_measurement_time_and_replay(self):
        peer = {'wg_ip': '10.0.0.2', 'endpoint': PUBLIC, 'handshake': 950, 'rx_bytes': 10, 'tx_bytes': 20}
        meta = {'at': 980, 'peers': {'10.0.0.2': KEY}}
        first = observe(meta, [peer], {}, 990, 1000)
        self.assertEqual(first['10.0.0.2']['at'], 950)
        self.assertEqual(observe(meta, [peer], first, 990, 1000), first)
        next_meta = dict(meta, at=990)
        one_way = observe(next_meta, [dict(peer, rx_bytes=11)], first, 995, 1000)
        self.assertEqual(one_way['10.0.0.2']['at'], 950)
        both = observe(next_meta, [dict(peer, rx_bytes=11, tx_bytes=21)], first, 995, 1000)
        self.assertEqual(both['10.0.0.2']['at'], 990)
        with self.assertRaises(ValueError):
            observe(dict(meta, at=900), [peer], first, 990, 1000)
