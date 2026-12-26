import unittest
from nas_revocation import scope


class RevocationTests(unittest.TestCase):
    def test_only_previously_managed_on_complete_export(self):
        managed = {'allowed', 'revoked'}
        current = {'allowed': {}, 'revoked': {}, 'manual': {}}
        desired = {'allowed': {}}
        counts, remove = scope(managed, current, desired, True, {})
        self.assertEqual(remove, {'revoked'})
        counts, remove = scope(managed, current, desired, True, counts)
        self.assertEqual(remove, {'revoked'})
        self.assertNotIn('manual', counts)

    def test_failed_or_untrusted_export_resets_confirmation(self):
        counts, _ = scope({'p'}, {'p': {}}, {}, True, {})
        counts, remove = scope({'p'}, {'p': {}}, {}, False, counts)
        self.assertEqual(counts, {})
        self.assertFalse(remove)
        self.assertFalse(scope({'p'}, {'p': {}}, {}, True, counts)[1])

    def test_restored_permission_cancels_pending(self):
        counts, _ = scope({'p'}, {'p': {}}, {}, True, {})
        counts, remove = scope({'p'}, {'p': {}}, {'p': {}}, True, counts)
        self.assertFalse(counts)
        self.assertFalse(remove)

    def test_complete_empty_export_never_removes_manual_peer(self):
        counts, _ = scope({'p'}, {'p': {}, 'manual': {}}, {}, True, {})
        self.assertEqual(scope({'p'}, {'p': {}, 'manual': {}}, {}, True, counts)[1], {'p'})
