import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import nas_install as install


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.inspect = patch.object(install, 'inspect_interface', return_value=('public-key', ['10.0.0.1']))
        self.inspect.start()
        self.addCleanup(self.inspect.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_reject_unassigned_ip(self):
        with self.assertRaises(ValueError):
            install.save(self.root, 'wg9', '10.0.0.2')
        self.assertFalse((self.root / install.PENDING).exists())

    def test_pending_does_not_change_active(self):
        install.save(self.root, 'wg9', '10.0.0.1')
        cfg = {'interface': 'wg5', 'wg_ip': '10.0.0.5'}
        install.startup(self.root, 'active', cfg)
        self.assertEqual(cfg['interface'], 'wg5')
        install.startup(self.root, 'shadow', cfg)
        self.assertEqual(cfg['interface'], 'wg9')

    def test_approve_requires_matching_shadow(self):
        install.save(self.root, 'wg9', '10.0.0.1')
        pending = json.loads((self.root / install.PENDING).read_text())
        cfg = {'interface': 'wg9', 'wg_ip': '10.0.0.1'}
        with self.assertRaises(ValueError):
            install.approve(self.root, 'active', cfg, pending)
        with self.assertRaises(ValueError):
            install.approve(self.root, 'shadow', cfg, dict(pending, public_key='other'))
        install.approve(self.root, 'shadow', cfg, pending)
        result = {'interface': 'wg5', 'wg_ip': '10.0.0.5'}
        install.startup(self.root, 'active', result)
        self.assertEqual(result, cfg)

    def test_changed_key_blocks_startup(self):
        install.save(self.root, 'wg9', '10.0.0.1')
        pending = json.loads((self.root / install.PENDING).read_text())
        install.approve(self.root, 'shadow', {'interface': 'wg9', 'wg_ip': '10.0.0.1'}, pending)
        with patch.object(install, 'inspect_interface', return_value=('changed', ['10.0.0.1'])):
            with self.assertRaises(ValueError):
                install.startup(self.root, 'active', {})

    def test_approval_locks_installer(self):
        install.save(self.root, 'wg9', '10.0.0.1')
        pending = json.loads((self.root / install.PENDING).read_text())
        install.approve(self.root, 'shadow', {'interface': 'wg9', 'wg_ip': '10.0.0.1'}, pending)
        self.assertTrue(install.installed(self.root))
        handler = unittest.mock.Mock()
        install.get(handler, self.root, 'shadow', {})
        handler.send_response.assert_called_with(303)
        handler.send_header.assert_any_call('Location', '/?tab=dashboard&notice=installed')

    def test_installed_rejects_post(self):
        install.complete(self.root, {'interface': 'wg5', 'wg_ip': '10.0.0.5'})
        handler = unittest.mock.Mock()
        handler.headers = {'Authorization': 'Basic test'}
        install.post(handler, 'Basic test', self.root, 'active', {}, lambda: None)
        handler.send_response.assert_called_with(303)
        handler.send_header.assert_any_call('Location', '/?tab=dashboard&notice=installed')
