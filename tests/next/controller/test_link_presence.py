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

    def test_staggered_directions_and_expiry(self):
        p, ip = Presence(), "100.100.100.5"
        p.observe("vps", 100, peer(0, 0), 90)
        p.observe("vps", 105, peer(1000, 0), 90)
        self.assertFalse(p.get("vps", 105, ip, 90, 105))
        p.observe("vps", 110, peer(1000, 1), 90)
        self.assertEqual(p.traffic_at("vps", ip), (105, 110))
        self.assertTrue(p.get("vps", 110, ip, 90, 110))
        p.observe("vps", 120, peer(2000, 1), 90)
        self.assertTrue(p.get("vps", 120, ip, 90, 120))
        p.observe("vps", 126, peer(3000, 1), 90)
        self.assertFalse(p.get("vps", 126, ip, 90, 126))
        p.observe("vps", 130, peer(0, 0), 90)
        self.assertEqual(p.traffic_at("vps", ip), (None, None))

    def test_reset_gap_and_sources(self):
        p = Presence()
        ip = "100.100.100.5"
        p.observe("gateway:a", 100, peer(500, 500), 45)
        p.observe("gateway:a", 110, peer(0, 0), 45)
        self.assertFalse(p.get("gateway:a", 110, ip, 45, 110))
        p.observe("gateway:a", 200, peer(500, 500), 45)
        self.assertIsNone(p.get("gateway:a", 200, ip, 45, 200))
        self.assertIsNone(p.get("vps", 200, ip, 90, 200))

    def test_rates_either_direction_and_stale(self):
        p, ip = Presence(), "100.100.100.5"
        p.observe("vps", 100, peer(0, 0), 90)
        self.assertIsNone(p.rate("vps", 100, ip, 90, 100))
        p.observe("vps", 110, peer(1000, 0), 90)
        self.assertEqual(p.rate("vps", 110, ip, 90, 110), (100.0, 0.0))
        self.assertFalse(p.get("vps", 110, ip, 90, 110))
        p.observe("vps", 120, peer(1000, 100000), 90)
        self.assertEqual(p.rate("vps", 120, ip, 90, 120), (0.0, 10000.0))
        self.assertTrue(p.get("vps", 120, ip, 90, 120))
        p.observe("vps", 130, peer(1000, 100000), 90)
        self.assertEqual(p.rate("vps", 130, ip, 90, 130), (0.0, 0.0))
        self.assertIsNone(p.rate("vps", 130, ip, 10, 141))
        p.observe("vps", 140, peer(0, 0), 90)
        self.assertIsNone(p.rate("vps", 140, ip, 90, 140))
        p.observe("vps", 150, peer(1000, 2000), 90)
        self.assertEqual(p.rate("vps", 150, ip, 90, 150), (100.0, 200.0))
        self.assertTrue(p.get("vps", 150, ip, 90, 150))
