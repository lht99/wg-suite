from pathlib import Path
import unittest


class ManagerApiPathTests(unittest.TestCase):
    def test_settings_routes_are_classified_as_json_api(self):
        source = (Path(__file__).parents[3] / 'app' / 'next' / 'agent' / 'nas_manager.py').read_text(encoding='utf-8')
        self.assertIn("clean in ('/settings/controller', '/settings/routes')", source)
        self.assertIn("clean.startswith('/settings/machine/')", source)


if __name__ == '__main__':
    unittest.main()
