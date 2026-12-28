"""The DDNS name of a gateway. No question leaves this computer."""
import unittest
from unittest.mock import patch

import gateway_host as names
from settings import Invalid

G = {'wg_ip': '10.9.9.2', 'public_key': 'K', 'label': 'NAS', 'endpoint': '203.0.113.7:40001'}


def packet(*records, code=0, number=b'ab'):
    """An answer with an alias in front of the addresses, as DDNS services give it."""
    question = b'\x03nha\x03net\0\0\x01\0\x01'
    alias = b'\xc0\x0c\0\x05\0\x01\0\0\0\x3c\0\x06\x03abc\xc0\x10'
    body = alias + b''.join(b'\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04' + bytes(map(int, r.split('.'))) for r in records)
    return number + bytes([0x81, 0x80 | code]) + b'\0\x01' + bytes([0, 1 + len(records)]) + b'\0\0\0\0' + question + body


class NameTests(unittest.TestCase):
    def setUp(self):
        names._KNOWN.clear()
        self.own, self.found, self.asked = {'host': 'nha.net', 'port': 0}, {'203.0.113.7'}, 0
        for target, new in (('chosen', lambda key: self.own), ('look', self.look)):
            patcher = patch.object(names, target, new)
            patcher.start()
            self.addCleanup(patcher.stop)

    def look(self, name):
        self.asked += 1
        return self.found

    def said(self, **more):
        names._KNOWN.clear()
        at, state = names.endpoint(dict(G, **more))
        return at, state and state['state']

    def test_answers(self):
        self.assertEqual(names.answer_of(packet('1.2.3.4', '5.6.7.8'), b'ab'), {'1.2.3.4', '5.6.7.8'})
        self.assertEqual(names.answer_of(packet(code=3), b'ab'), set())
        for wrong in (b'', packet('1.2.3.4', number=b'xx'), packet(code=2)):
            with self.assertRaises(ValueError):
                names.answer_of(wrong, b'ab')
        with self.assertRaises(IndexError):
            names.answer_of(packet('1.2.3.4')[:20], b'ab')

    def test_the_address_that_is_in_use_decides(self):
        self.assertEqual(self.said(), ('nha.net:40001', 'ok'))
        self.found = {'203.0.113.8'}
        self.assertEqual(self.said(), (G['endpoint'], 'other'))
        self.found = set()
        self.assertEqual(self.said(), (G['endpoint'], 'other'))
        self.found = None  # Nobody can be asked: the name is right until something else is known.
        self.assertEqual(self.said(), ('nha.net:40001', 'unknown'))
        self.assertEqual(self.said(endpoint=''), ('', 'away'))
        self.own = {'host': 'nha.net', 'port': 51820}
        self.assertEqual(self.said(endpoint=''), ('nha.net:51820', 'away'))
        self.own = {'host': '203.0.113.7', 'port': 0}
        self.assertEqual(self.said(), ('203.0.113.7:40001', 'ok'))
        self.own = None
        self.assertEqual(names.endpoint(G), (G['endpoint'], None))

    def test_a_router_that_changes_the_port(self):
        self.assertNotIn('shifted', names.endpoint(dict(G, lan_port=40001))[1])
        at, said = names.endpoint(dict(G, lan_port=51820))
        self.assertEqual((at, said['state'], said['shifted'], said['inside']), ('nha.net:40001', 'ok', 40001, 51820))
        self.own = {'host': 'nha.net', 'port': 51820}
        self.assertNotIn('shifted', names.endpoint(dict(G, lan_port=51821))[1])

    def test_asked_once_a_minute(self):
        for _ in range(5):
            names.endpoint(G)
        self.assertEqual(self.asked, 1)

    def test_choosing(self):
        data, line = names.choose({'a': 1, 'gateway_hosts': {'other': {}}}, G, ' Nha.DuckDNS.org:51820 ')
        self.assertEqual(data, {'a': 1, 'gateway_hosts': {'other': {}, 'K': {'host': 'nha.duckdns.org', 'port': 51820}}})
        self.assertIn('nha.duckdns.org', line)
        self.assertEqual(names.choose(data, G, '')[0]['gateway_hosts'], {'other': {}})
        for wrong in ('nha', 'a_b.net', '10.0.0.1', '1.2.3', 'a.net:0', 'a..net', 'a.net/x', '\u00e9.net'):
            with self.assertRaises(Invalid, msg=wrong):
                names.choose({}, G, wrong)
