import unittest
import nas_tabs


class TabsTests(unittest.TestCase):
    def test_menu_has_pages_and_no_api(self):
        html = nas_tabs.render('/?tab=cli', interface='wg5', database=True).decode()
        for path in ('/console', '/gateway', '/database'):
            self.assertIn(path, html)
        self.assertNotIn('API', html)
        self.assertNotIn('/api/', html)
        for old in ('status', 'interfaces', 'api_peers', 'cli'):  # Old bookmarks open the overview.
            self.assertIn('data-tab="dashboard" class="active"', nas_tabs.render('/?tab=' + old).decode())
        self.assertIn('data-tab="gateway" class="active"', nas_tabs.render('/?tab=rules').decode())
        self.assertNotIn('data-tab="database"', nas_tabs.render('/').decode())

    def test_install_remains_locked(self):
        self.assertNotIn('data-tab="install"', nas_tabs.render('/').decode())
        self.assertIn('data-tab="install"', nas_tabs.render('/', install_enabled=True).decode())
