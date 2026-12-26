import unittest

import nas_console
import nas_tabs


class OverviewTests(unittest.TestCase):
    def test_overview_contains_status_controls_and_interface_selector(self):
        page = nas_console.page({'interface': 'wg5', 'server_connection': {}}, [], [], False, 'active').decode()
        for value in ('Kết nối Controller', 'Thiết bị đang kết nối', 'wg-interface', 'data-current="wg5"',
                      'data-agent="debug"', '/api/v1/interfaces', '/console/peers?interface='):
            self.assertIn(value, page)

    def test_old_tab_links_resolve_to_overview(self):
        for key in ('dashboard', 'status', 'interfaces'):
            page = nas_tabs.render('/?tab=' + key).decode()
            self.assertIn('data-tab="dashboard" class="active"', page)
            self.assertIn('src="/console"', page)
            self.assertNotIn('data-tab="status"', page)
            self.assertNotIn('data-tab="interfaces"', page)
