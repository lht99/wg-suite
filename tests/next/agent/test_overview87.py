import time
import unittest
from unittest.mock import patch

from modules import wg_dump
import nas_console


class ReadingTests(unittest.TestCase):
    def test_one_reading_serves_everybody_for_a_moment(self):
        answers, clock = {'allowed-ips': 'k\t10.9.9.5/32\n', 'latest-handshakes': 'k\t7\n', 'transfer': 'k\t1\t2\n', 'endpoints': '', 'persistent-keepalive': ''}, [100.0]
        class Done: pass
        def run(command, **options):
            calls.append(command)
            done = Done(); done.stdout = answers[command[3]]
            return done
        calls = []
        with patch.dict(wg_dump._LATEST, clear=True), patch.object(wg_dump.subprocess, 'run', run), patch.object(wg_dump.time, 'monotonic', lambda: clock[0]):
            wg_dump.dump('wg9')
            first = wg_dump.recent('wg9'); first['k']['endpoint'] = 'changed by a caller'
            self.assertEqual((len(calls), wg_dump.recent('wg9')['k']['endpoint']), (5, ''))
            clock[0] += 2
            wg_dump.recent('wg9')
            self.assertEqual(len(calls), 10)


class NameTests(unittest.TestCase):
    def test_names_first_keys_in_details_and_controller_shown(self):
        peers = [{'key': 'AAAAAAAAAAAA', 'public_key': 'A' * 43 + '=', 'allowed_ips': '10.9.9.10/32', 'ip': '10.9.9.10', 'name': '<Phone>', 'handshake': int(time.time()) - 5, 'is_controller': False},
                 {'key': 'BBBBBBBBBBBB', 'allowed_ips': '10.9.9.3/32', 'ip': '10.9.9.3', 'name': '', 'handshake': 0, 'is_controller': False},
                 {'key': 'CCCCCCCCCCCC', 'allowed_ips': '10.9.9.1/32', 'ip': '10.9.9.1', 'name': '', 'handshake': 0, 'is_controller': True}]
        state = {'interface': 'wgs0', 'controller': {'address': '10.9.9.1:9555', 'version': '87', 'endpoint': '192.0.2.1:51820', 'handshake': 0, 'wg_ip': '10.9.9.2'}, 'update': None}
        page = nas_console.page(state, peers, [], False, 'active').decode()
        for text in ('10.9.9.1:9555', '192.0.2.1:51820', 'wgs0 · 10.9.9.2', '>&lt;Phone&gt;</button>', '>10.9.9.3</button>', 'Controller (VPS)'):
            self.assertIn(text, page)
        self.assertLess(page.index('>Controller (VPS)</button>'), page.index('>10.9.9.3</button>'))
        self.assertLess(page.index('>10.9.9.3</button>'), page.index('&lt;Phone&gt;'))
        self.assertGreater(page.index('<dd>' + 'A' * 43), page.index('<tr class="more" hidden>'))


if __name__ == '__main__':
    unittest.main()
