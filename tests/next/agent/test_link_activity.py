import unittest

from nas_link_activity import Bidirectional
from nas_traffic_view import indicator


def peer(rx, tx, handshake=0):
    return {'transfer_rx': rx, 'transfer_tx': tx, 'latest_handshake': handshake}


class LinkTests(unittest.TestCase):
    def test_requires_both_directions_in_same_interval(self):
        link = Bidirectional()
        self.assertFalse(link.sample({'p': peer(0, 0, 9999)}, 0))
        self.assertEqual(link.sample({'p': peer(200, 200)}, 10), {'p'})
        self.assertFalse(link.sample({'p': peer(200, 900)}, 20))
        self.assertFalse(link.sample({'p': peer(900, 900)}, 30))
        self.assertFalse(link.sample({'p': peer(900, 1500)}, 40))
        self.assertNotIn('flow', indicator({'tx_bps': 100, 'online': False}))

    def test_reset_gap_and_small_packets(self):
        link = Bidirectional()
        link.sample({'p': peer(0, 0)}, 0)
        self.assertFalse(link.sample({'p': peer(32, 32)}, 10))
        self.assertEqual(link.sample({'p': peer(500, 500)}, 20), {'p'})
        self.assertFalse(link.sample({'p': peer(0, 0)}, 30))
        self.assertFalse(link.sample({'p': peer(500, 500)}, 100))
