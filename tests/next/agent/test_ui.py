import unittest
from nas_console import notable, page


class ViewTests(unittest.TestCase):
    def test_recent_logs_are_limited_and_newest_first(self):
        events = [(str(i), 'event-' + str(i)) for i in range(105)]
        body = page({'status': 'ok'}, [], events, False, 'active').decode()
        self.assertNotIn('event-4<', body)
        short, full = body.split('Nhật ký đầy đủ (100)')
        self.assertIn('event-5<', full)
        self.assertLess(full.index('event-104<'), full.index('event-103<'))
        self.assertIn('event-100<', short)
        self.assertNotIn('event-99<', short)
        self.assertIn('max-height:300px', body)

    def test_short_list_leaves_out_routine_and_repeats(self):
        said = ['Đồng bộ: đang khởi động', 'Đồng bộ: bình thường', 'Đồng bộ xong: 3 thiết bị khớp với Controller.', 'Đã đăng nhập Controller.',
                'Lan (10.9.9.9) đổi địa chỉ: 203.0.113.5:1000 → 203.0.113.5:1001',
                'THÀNH CÔNG: Lan (10.9.9.9) đổi địa chỉ từ 203.0.113.5:1000 sang 203.0.113.5:1001.',
                'THÀNH CÔNG: Lan (10.9.9.9) nhận địa chỉ 203.0.113.5:1000 từ Controller.',
                'Đang thêm Lan (10.9.9.9), AllowedIPs 10.9.9.9/32.']
        self.assertEqual(notable([('1', s) for s in said]), [])
        added, late = 'THÀNH CÔNG: đã thêm Lan (10.9.9.9), AllowedIPs 10.9.9.9/32.', 'Chưa lấy được danh sách từ Controller: VPS không trả lời. Agent tự thử lại.'
        rows = [('1', added), ('2', late), ('3', 'Đồng bộ: có lỗi'), ('4', said[0]), ('5', late), ('6', said[1]), ('7', said[2]), ('8', said[1])]
        self.assertEqual(notable(rows), [('6', said[1]), ('5', late), ('3', 'Đồng bộ: có lỗi'), ('1', added)])

    def test_escapes_log_and_peer(self):
        body = page({}, [{'allowed_ips': '<script>'}], [('now', '<img>')], False, 'shadow').decode()
        self.assertIn('&lt;script&gt;', body)
        self.assertIn('&lt;img&gt;', body)
        self.assertIn('data-agent="debug"', body)
        self.assertNotIn('action="/cli"', body)
