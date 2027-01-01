import io
import unittest
from unittest.mock import Mock, patch

import nas_agent_api
import nas_interfaces
import nas_traffic_view as view

HOME = '203.0.113.7:50301'


def device(**more):
    return {'key': 'K', 'public_key': 'PUBLICKEY', 'allowed_ips': '10.9.9.3/32', 'ip': '10.9.9.3', 'name': 'Phone', 'handshake': 995, 'connected': True, 'rx': 2048, 'tx': 1048576,
            'wireguard': HOME, 'controller': HOME, 'saved': HOME, 'keepalive': '2', **more}


class DeviceTests(unittest.TestCase):
    def test_equal_addresses_are_one_line(self):
        page = view.render([device()], 1000)
        self.assertIn('✓ Khớp tất cả', page)
        shown, details = page.split('<tr class="more" hidden>')
        self.assertEqual(shown.count(HOME), 1)
        self.assertNotIn('PUBLICKEY', shown.replace('data-key="PUBLICKEY"', ''))
        for text in ('<dd>10.9.9.3/32</dd>', '<dd>PUBLICKEY</dd>', '<dt>Keepalive</dt><dd>2 giây</dd>'):
            self.assertIn(text, details)

    def test_only_the_address_that_differs_is_named(self):
        page = view.render([device(saved='198.51.100.9:1')], 1000)
        self.assertIn('Lệch: Đã lưu<', page)
        self.assertIn('198.51.100.9:1', page)
        self.assertIn('<dt>Địa chỉ đã lưu</dt>', page)  # All three beside each other.
        self.assertNotIn('<dt>Địa chỉ', view.render([device()], 1000))
        self.assertNotIn('Controller báo', page.split('class="more"')[0])
        self.assertNotIn('Khớp', view.render([device(saved=None)], 1000))
        self.assertNotIn('Khớp', view.render([device(is_controller=True)], 1000))

    def test_numbers_are_from_the_side_of_the_device(self):
        page = view.render([device(rx_bps=1024, tx_bps=2048, online=True, traffic_active=True)], 1000)
        self.assertIn('↓ 1.0 MB</span> <span>↑ 2.0 KB', page)
        self.assertIn('↓ 2.0 KB/s</span> <span>↑ 1.0 KB/s', page)
        self.assertIn('Đang truyền dữ liệu', page)

    def test_state_in_words_and_private_address(self):
        self.assertIn('Bắt tay 5 giây trước', view.render([device()], 1000))
        self.assertIn('Mất kết nối', view.render([device(connected=False)], 1000))
        self.assertIn('Chưa kết nối lần nào', view.render([device(connected=False, handshake=0)], 1000))
        self.assertIn('Mạng nội bộ', view.render([device(wireguard='192.168.1.5:4000')], 1000))
        self.assertIn('Chưa có', view.render([device(wireguard='')], 1000))

    def test_networks_behind_the_device(self):
        self.assertIn('Dải thêm: 192.168.50.0/24<', view.render([device(allowed_ips='10.9.9.3/32,192.168.50.0/24')], 1000))
        self.assertNotIn('Dải thêm', view.render([device()], 1000))

    def test_what_the_device_sends_here(self):
        page = view.render([device(through='1.1.1.1/32,192.168.1.0/24')], 1000)
        self.assertIn('Nhận từ Controller: 1.1.1.1/32, 192.168.1.0/24<', page)
        self.assertIn('<dt>Nhận từ Controller</dt>', page)

    def test_a_marked_text_elsewhere_does_not_block_a_row(self):
        import nas_console
        self.assertIn('tr.contains(marked.anchorNode)', nas_console.FILTER)
        self.assertNotIn("||!getSelection().isCollapsed)return", nas_console.FILTER)

    def test_errors_and_nothing(self):
        self.assertIn('&lt;x', view.render({'error': '<x'}))
        self.assertIn('chưa có thiết bị', view.render([]))

    def test_keys_are_in_the_diagnosis(self):
        rows = nas_agent_api.debug_rows([device(), device(saved='other'), device(saved='')])
        self.assertEqual([r['comparison'] for r in rows], ['match', 'different', 'unknown'])
        self.assertEqual((rows[0]['public_key'], rows[0]['name']), ('PUBLICKEY', 'Phone'))

    def test_other_interface_uses_the_same_table(self):
        clock, peer = [0], {'transfer_rx': 0, 'transfer_tx': 0, 'latest_handshake': 0, 'allowed_ips': '10.7.0.2/32', 'endpoint': HOME}
        reader = nas_interfaces.InterfaceReader(lambda: ['wg7'], lambda name: {'pub': dict(peer)}, lambda: clock[0], lambda: 1000)
        reader.peers('wg7')
        clock[0], peer['transfer_rx'], peer['transfer_tx'] = 4, 4096, 8192
        handler = Mock(path='/console/peers?interface=wg7', wfile=io.BytesIO())
        with patch.object(nas_interfaces, 'READER', reader):
            nas_interfaces.handle(handler)
        page = handler.wfile.getvalue().decode()
        self.assertIn('>10.7.0.2</button>', page)
        self.assertIn('↓ 2.0 KB/s', page)
        handler = Mock(path='/console/peers?interface=no', wfile=io.BytesIO())
        with patch.object(nas_interfaces, 'READER', reader):
            nas_interfaces.handle(handler)
        handler.send_response.assert_called_with(404)


if __name__ == '__main__':
    unittest.main()
