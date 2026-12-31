"""Path from the Controller to the Internet, built from signals the agent already has."""
from html import escape
import threading
import time

LABELS = {'ok': 'Tốt', 'warn': 'Cần xem', 'bad': 'Lỗi', 'unknown': 'Chưa rõ'}


def sync_rows(data):
    from modules.sync_state import NAMES, describe
    paths = (data or {}).get('paths', [])
    events = (data or {}).get('events', [])
    rows = ''.join('<li><b>%s</b> · %s · %s</li>' % (
        escape(NAMES.get(p['path'], p['path'])), escape(NAMES.get(p['reason'], p['reason'])),
        escape(('%s ms' % p['ms']) if p.get('ms') is not None else 'Chưa có độ trễ'))
        for p in paths)
    rows += ''.join('<li>%s · %s</li>' % (time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e['at'])),
        escape(describe(e['kind'], e.get('path'), e.get('node'), e['reason'], e['duration'])))
        for e in reversed(events[-20:]))
    return '<ul>' + rows + '</ul>' if rows else '<p>Chưa có dữ liệu đường đồng bộ.</p>'
CSS = """
.chain{list-style:none;display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:0;padding:0}
.chain li{background:#0e192a;border:1px solid #28384e;border-radius:10px;padding:10px 12px;overflow-wrap:anywhere}
.chain li.bad{border-color:#a34a4a}.chain li.warn{border-color:#8a6a24}
.chain b{display:block}.chain p{font-size:13px;color:#bac7da;margin-top:6px}
.mark{font-size:12px;border-radius:6px;padding:1px 7px;background:#26374e;color:#c4d3e7}
.ok .mark{background:#17483b;color:#b8f2d8}.warn .mark{background:#5c4215;color:#ffe2b3}.bad .mark{background:#682e38;color:#ffd5d5}
.verdict{margin-bottom:12px}
"""


class Inspector:
    """Run the slow read-only gateway inspection in the background and reuse it."""

    def __init__(self, inspect, ttl=60, clock=time.monotonic):
        self.inspect, self.ttl, self.clock = inspect, ttl, clock
        self.lock = threading.Lock()
        self.report, self.moment, self.running = None, None, False

    def get(self):
        """Return (report or None, age in seconds or None) without waiting."""
        with self.lock:
            age = None if self.moment is None else self.clock() - self.moment
            if not self.running and (age is None or age >= self.ttl):
                self.running = True
                threading.Thread(target=self._refresh, daemon=True).start()
            return self.report, age

    def _refresh(self):
        report = None
        try:
            report = self.inspect()
        except Exception:
            pass  # An unreadable report is shown as unknown.
        with self.lock:
            self.report, self.moment, self.running = report, self.clock(), False


def ago(seconds):
    if seconds < 60:
        return f'{int(seconds)} giây trước'
    if seconds < 3600:
        return f'{int(seconds // 60)} phút trước'
    return f'{int(seconds // 3600)} giờ trước'


def links(state, peers, paused, report=None, inspected=False, now=None):
    """Return [{name, level, text}] ordered from the Controller to the Internet."""
    now = time.time() if now is None else now
    result = []

    def add(name, level, text):
        result.append({'name': name, 'level': level, 'text': text})

    connection = state.get('server_connection') or {}
    attempt, success = connection.get('attempt', 0), connection.get('success', 0)
    last = f' Lần thành công cuối: {ago(now - success)}.' if success and now >= success else ''
    if paused:
        add('Controller', 'unknown', 'Không liên lạc vì sync đang tạm dừng.' + last)
    elif not attempt or not 0 <= now - attempt <= connection.get('max_age', 120):
        add('Controller', 'unknown', 'Chưa có lần kết nối gần đây.' + last)
    elif connection.get('ok'):
        add('Controller', 'ok', f'Nhận cấu hình {ago(now - success)}.')
    else:
        add('Controller', 'bad', 'Không kết nối hoặc không xác thực được. Kiểm tra mạng tới VPS và nhật ký bên dưới.' + last)

    status, updated = state.get('status', 'unknown'), state.get('updated_at')
    fresh = isinstance(updated, (int, float)) and 0 <= now - updated <= state.get('max_age', 120)
    reason = ' · '.join(str(state[k]) for k in ('step', 'error') if state.get(k))
    if paused:
        add('Đồng bộ', 'warn', 'Đang tạm dừng. Các thiết bị hiện có vẫn hoạt động. Bấm "Tiếp tục sync" để chạy lại.')
    elif not fresh:
        add('Đồng bộ', 'unknown' if not updated else 'bad', 'Agent chưa cập nhật trạng thái gần đây. Kiểm tra log container.')
    elif status == 'ok':
        add('Đồng bộ', 'ok', 'Thiết bị và AllowedIPs khớp với Controller.')
    elif status in ('starting', 'restarting'):
        add('Đồng bộ', 'unknown', 'Agent đang khởi động hoặc đăng ký lại.')
    elif status == 'empty_export':
        add('Đồng bộ', 'warn', 'Controller trả về danh sách trống. Kiểm tra quyền gateway trên VPS.')
    else:
        add('Đồng bộ', 'bad', 'Lần đồng bộ gần nhất chưa hoàn tất. Xem nhật ký bên dưới.' + (f' ({reason})' if reason else ''))

    checks = {c['name']: c for c in (report or {}).get('checks', []) if isinstance(c, dict)}
    pending = 'Đang kiểm tra…' if not inspected else 'Không đọc được kết quả kiểm tra. Mở tab Gateway để thử lại.'

    def passed(name):
        return bool(checks.get(name, {}).get('ok'))

    if not isinstance(peers, list):
        add('WireGuard', 'bad', f'Không đọc được {state.get("interface")}. Kiểm tra interface còn chạy.')
    elif checks and not passed('wireguard_identity'):
        add('WireGuard', 'warn', f'Đọc được {len(peers)} thiết bị nhưng interface hoặc IP chưa khớp lựa chọn đã cài.')
    elif checks and not passed('wireguard_routes'):
        add('WireGuard', 'warn', f'Đọc được {len(peers)} thiết bị nhưng chưa thấy route của mạng WireGuard.')
    else:
        recent = sum(bool(p.get('connected')) for p in peers if isinstance(p, dict))
        add('WireGuard', 'ok', f'{recent}/{len(peers)} thiết bị đã kết nối.')

    audit = (report or {}).get('forward_audit') or {}
    routes = audit.get('routes', [])
    if not checks:
        add('Đường ra Internet', 'unknown', pending)
    elif not passed('ipv4_forward'):
        add('Đường ra Internet', 'bad', 'IPv4 forwarding đang tắt hoặc không đọc được, thiết bị không đi qua NAS được.')
    elif not passed('default_egress'):
        add('Đường ra Internet', 'bad', 'NAS chưa có đường ra Internet hợp lệ. Kiểm tra mạng của NAS.')
    elif any(r.get('matches') is False for r in routes):
        wrong = ', '.join(str(r.get('source')) for r in routes if r.get('matches') is False)
        add('Đường ra Internet', 'warn', f'Route của {wrong} không đi qua {audit.get("egress")}. Xem tab Gateway.')
    elif audit.get('errors') or any(r.get('matches') is None for r in routes):
        add('Đường ra Internet', 'warn', 'Chưa đối chiếu được route của mọi peer. Xem tab Gateway.')
    else:
        add('Đường ra Internet', 'ok', f'Forwarding bật, đi ra qua {audit.get("egress")}.')

    # Reading firewall rules never proves that traffic passes, so this link is never "ok".
    if not checks:
        add('Firewall / NAT', 'unknown', pending)
    elif (report or {}).get('refused'):
        add('Firewall / NAT', 'bad', 'Tường lửa của NAS đang chặn dải %s. Cho phép dải này trong DSM, xem hướng dẫn ở trang Tất cả interface.' % report['refused']['network'])
    elif not (passed('iptables-legacy') or passed('iptables-nft')):
        add('Firewall / NAT', 'warn', 'Không đọc được firewall. Thử Internet từ một client.')
    else:
        add('Firewall / NAT', 'unknown', 'Đọc được rule nhưng chưa thể kết luận. Thử Internet từ một client.')
    return result


def render(items, age=None):
    broken = next((i for i in items if i['level'] == 'bad'), None) or next((i for i in items if i['level'] == 'warn'), None)
    if broken:
        verdict = 'Kiểm tra trước: ' + broken['name']
    elif any(i['level'] == 'unknown' for i in items[:-1]):
        verdict = 'Chưa đủ dữ liệu để kết luận'
    else:
        verdict = 'Chưa phát hiện vấn đề'
    note = '' if age is None else f' <small>Gateway kiểm tra {ago(age)}</small>'
    rows = ''.join(f'<li class="{i["level"]}"><span class="mark">{LABELS[i["level"]]}</span><b>{escape(i["name"])}</b>'
                   f'<p>{escape(i["text"])}</p></li>' for i in items)
    return f'<p class="verdict"><b>{escape(verdict)}</b>{note}</p><ol class="chain">{rows}</ol>'
