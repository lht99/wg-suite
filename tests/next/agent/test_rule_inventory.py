import unittest
from unittest.mock import patch
import nas_rule_inventory as inv


def rule(handle=1, iface='wg5', packets=1):
    return {'family': 'ip', 'table': 'filter', 'chain': 'forward', 'handle': handle,
            'expr': [{'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': iface}},
                     {'counter': {'packets': packets, 'bytes': 100}}, {'accept': None}]}


class InventoryTests(unittest.TestCase):
    def test_exact_interface_only(self):
        rows = inv.inventory('wg5', [{'rule': rule()}, {'rule': rule(2, 'wg6')}])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['rule']['handle'], 1)

    def test_counter_changes_do_not_invalidate_identity(self):
        self.assertEqual(inv.digest(rule(packets=1)), inv.digest(rule(packets=99)))
        self.assertNotEqual(inv.digest(rule(1)), inv.digest(rule(2)))

    def test_chain_order_and_stale_confirmation(self):
        a, b = rule(1), rule(2)
        self.assertNotEqual(inv.digest([a, b]), inv.digest([b, a]))
        with self.assertRaises(ValueError):
            inv.delete('/unused', {'interface': 'wg5'}, 'active', 'bad', 'DELETE')

    def test_shadow_cannot_modify(self):
        with patch.dict(inv.os.environ, {'NAS_GATEWAY_MANAGEMENT': '1'}):
            with self.assertRaises(ValueError):
                inv.add_to_imported('/unused', {}, 'shadow', '', '', '', 'ADD')
