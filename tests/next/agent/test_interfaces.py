import io
import json
import unittest
from unittest.mock import Mock, patch
import nas_interfaces as ni


def peer(rx=10, tx=20, handshake=0):
    return {'transfer_rx': rx, 'transfer_tx': tx, 'latest_handshake': handshake,
            'allowed_ips': '10.0.0.1/32', 'endpoint': 'example:123'}


class InterfaceTests(unittest.TestCase):
    def test_discovery_validation_and_cache(self):
        clock = [0]
        discover = Mock(return_value=['wg5', 'wg9', '--help', 'wg5'])
        read = Mock(return_value={'pub': peer()})
        reader = ni.InterfaceReader(discover, read, lambda: clock[0], lambda: 1000 + clock[0])
        self.assertEqual(reader.interfaces(), ['wg5', 'wg9'])
        with self.assertRaises(KeyError):
            reader.peers('--help')
        with self.assertRaises(KeyError):
            reader.peers('wg0')
        self.assertFalse(reader.peers('wg5')['peers'][0]['online_estimate'])
        reader.peers('wg5')
        read.assert_called_once_with('wg5')
        clock[0] = 6
        read.return_value = {'pub': peer(rx=150, tx=160)}
        row = reader.peers('wg5')['peers'][0]
        self.assertTrue(row['online_estimate'])
        self.assertEqual(row['activity'], 1006)

    def test_counter_reset_and_separate_interfaces(self):
        clock = [0]
        read = Mock(return_value={'pub': peer()})
        reader = ni.InterfaceReader(lambda: ['wg5', 'wg9'], read, lambda: clock[0], lambda: 1000 + clock[0])
        reader.peers('wg5')
        clock[0] = 6
        self.assertFalse(reader.peers('wg9')['peers'][0]['online_estimate'])
        read.return_value = {'pub': peer(rx=0, tx=0)}
        self.assertFalse(reader.peers('wg5')['peers'][0]['online_estimate'])

    def test_api_and_errors(self):
        handler = Mock()
        handler.wfile = io.BytesIO()
        handler.path = '/api/v1/interfaces'
        reader = ni.InterfaceReader(lambda: ['wg5'], lambda n: {'pub': peer()})
        with patch.object(ni, 'READER', reader):
            ni.handle(handler)
            self.assertEqual(json.loads(handler.wfile.getvalue()), {'interfaces': ['wg5']})
            handler.path = '/api/v1/peers?interface=unknown'
            ni.handle(handler)
            handler.send_response.assert_called_with(404)
            handler.path = '/api/v1/peers'
            ni.handle(handler)
            handler.send_response.assert_called_with(400)

    def test_discovery_failure(self):
        handler = Mock()
        handler.path = '/api/v1/interfaces'
        handler.wfile = io.BytesIO()
        reader = ni.InterfaceReader(Mock(side_effect=OSError('unavailable')))
        with patch.object(ni, 'READER', reader):
            ni.handle(handler)
        handler.send_response.assert_called_with(503)
