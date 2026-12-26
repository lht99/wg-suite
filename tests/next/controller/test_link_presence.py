import unittest

from link_presence import Presence


def peer(rx, tx):
    return [{"wg_ip": "100.100.100.5", "rx_bytes": rx, "tx_bytes": tx}]


class PresenceTests(unittest.TestCase):
    def test_both_directions_and_no_handshake_fallback(self):
        p = Presence()
        ip = "100.100.100.5"
        p.observe("vps", 100, peer(0, 0), 90)
        self.assertIsNone(p.get("vps", 100, ip, 90, 100))
        p.observe("vps", 130, peer(200, 200), 90)
        self.assertTrue(p.get("vps", 130, ip, 90, 130))
        p.observe("vps", 160, peer(200, 900), 90)
        self.assertFalse(p.get("vps", 160, ip, 90, 160))
        self.assertIsNone(p.get("vps", 160, ip, 90, 251))

    def test_reset_gap_and_sources(self):
        p = Presence()
        ip = "100.100.100.5"
        p.observe("gateway:a", 100, peer(500, 500), 45)
        p.observe("gateway:a", 110, peer(0, 0), 45)
        self.assertFalse(p.get("gateway:a", 110, ip, 45, 110))
        p.observe("gateway:a", 200, peer(500, 500), 45)
        self.assertIsNone(p.get("gateway:a", 200, ip, 45, 200))
        self.assertIsNone(p.get("vps", 200, ip, 90, 200))
