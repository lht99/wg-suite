"""Bounded event journal and WireGuard counter sampling helpers."""
from collections import deque
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import threading


GMT7 = timezone(timedelta(hours=7), 'GMT+7')


def timestamp(moment=None):
    return (datetime.now(GMT7) if moment is None else datetime.fromtimestamp(moment, GMT7)).strftime('%Y-%m-%d %H:%M:%S GMT+7')


def endpoint(value):
    if not isinstance(value, str) or len(value) > 80:
        return None
    try:
        host, port = value.rsplit(':', 1)
        ipaddress.ip_address(host.strip('[]'))
        if not 0 < int(port) < 65536:
            return None
        return value
    except (ValueError, TypeError):
        return None


def who(data):
    """The device as the Controller calls it."""
    ip, name = str(data.get('wg_ip') or '')[:15], str(data.get('name') or '')[:80]
    return '%s (%s)' % (name, ip) if name and ip else name or ip


def address(allowed):
    """How to call a peer that has no name: its VPN address, never its public key."""
    parts = [n.strip() for n in str(allowed or '').split(',') if n.strip()]
    return next((n[:-3] for n in parts if n.endswith('/32')), parts[0] if parts else 'chưa có IP')


def cidrs(value):
    return ', '.join(sorted(n.strip() for n in str(value or '').split(',') if n.strip()))[:300] or 'trống'


TROUBLE = (('refused', 'VPS từ chối kết nối, có thể Controller đang khởi động lại'), ('10061', 'VPS từ chối kết nối, có thể Controller đang khởi động lại'), ('10054', 'VPS ngắt kết nối giữa chừng, có thể Controller đang khởi động lại'), ('10060', 'VPS không trả lời'), ('reset by peer', 'VPS ngắt kết nối giữa chừng, có thể Controller đang khởi động lại'),
           ('empty controller response', 'VPS ngắt kết nối giữa chừng, có thể Controller đang khởi động lại'), ('timed out', 'VPS không trả lời'), ('unreachable', 'không có đường mạng tới VPS'), ('no route', 'không có đường mạng tới VPS'),
           ('session expired', 'phiên đã hết hạn, agent đăng nhập lại'), ('authentication failed', 'Controller chưa trả lời hoặc không nhận khóa của máy này'), ('response authentication', 'chữ ký của Controller không đúng'),
           ('moved to another vps', 'Controller đã chuyển sang VPS khác'), ('gateway role disabled', 'Controller đã tắt vai trò gateway của máy này'))


def trouble(event, data):
    """A failed round in words. The answer itself is never shown: it may hold keys."""
    said = data.get('message') if isinstance(data, dict) else data
    reason = next((words for token, words in TROUBLE if token in str(said or '').lower()), '')
    what = {'EXPORT ERROR': 'Chưa lấy được danh sách từ Controller', 'REGISTER ERROR': 'Chưa đăng nhập được Controller', 'SYNC ERROR': 'Lượt đồng bộ bị lỗi'}[event]
    return what + (': ' + reason if reason else '') + '. Agent tự thử lại.'


def describe(event, data):
    """Words for the log and the page, or '' for a step that needs none."""
    if event == 'REGISTER OK':
        return 'Đã đăng nhập Controller.'
    if event == 'SYNC OK':
        return 'Đồng bộ xong: %s thiết bị khớp với Controller.' % (data or {}).get('managed', 0)
    if event in ('EXPORT ERROR', 'REGISTER ERROR', 'SYNC ERROR'):
        return trouble(event, data)
    if event in ('APPLY OK', 'REMOVE OK', 'PLAN', 'TCP ERROR', 'EXPORT EMPTY; SYNC SKIPPED'):  # TCP ERROR: the round that failed says it.
        return ''  # The check afterwards says what is really in use.
    if event == 'PEER UPDATE' and isinstance(data, dict):
        changes = data.get('changes') or {}
        said = [label + ' ' + show(changes[k].get('old')) + ' → ' + show(changes[k].get('new')) for k, label, show in
                (('allowed_ips', 'AllowedIPs', cidrs), ('endpoint', 'địa chỉ', lambda v: endpoint(v) or 'chưa có'), ('persistent_keepalive', 'keepalive', str)) if k in changes]
        return 'Đang đặt cho %s: %s.' % (who(data), '; '.join(said))
    if event == 'PEER ADD' and isinstance(data, dict):
        return 'Đang thêm %s, AllowedIPs %s.' % (who(data), cidrs(data.get("allowed_ips")))
    if event == 'PEER REMOVE' and isinstance(data, dict):
        return 'Đang gỡ %s.' % address(data.get('allowed_ips'))
    if event == 'APPLY FAILED' and isinstance(data, dict):
        return 'LỖI: không đặt được tham số cho %s: %s. Agent tự thử lại.' % (who(data), str(data.get('error') or 'không rõ lý do')[:200])
    if event == 'SYNC PARTIAL' and isinstance(data, dict):
        return 'Đồng bộ chưa trọn: %s lệnh bị lỗi, %s thiết bị chưa đúng tham số.' % (data.get('command_failures'), data.get('unverified_peers'))
    if event == 'EXPORT INVALID' and isinstance(data, str):
        return 'Bỏ qua danh sách từ Controller vì có giá trị sai: ' + data[:160]
    if not isinstance(data, dict):
        data = {}
    if event == 'PEER REVOKED':
        try:
            nets = [ipaddress.ip_network(n.strip(), strict=True)
                    for n in data.get('allowed_ips', '').split(',') if n.strip()]
            peer = next((str(n.network_address) for n in nets
                         if n.version == 4 and n.prefixlen == 32), None)
            if peer:
                return f'THÀNH CÔNG: đã gỡ {peer} theo Controller.'
            return 'THÀNH CÔNG: đã gỡ một thiết bị theo Controller.'
        except (ValueError, AttributeError):
            return 'THÀNH CÔNG: đã gỡ một thiết bị.'
    if event == 'REVOKE PENDING':
        count = data.get('count')
        if type(count) is not int or count < 0:
            return 'Danh sách từ Controller thiếu thiết bị; agent đang chờ xác nhận trước khi gỡ.'
        peers = []
        for allowed in data.get('allowed_ips', [])[:10]:
            if not isinstance(allowed, str):
                continue
            try:
                for raw in allowed.split(','):
                    net = ipaddress.ip_network(raw.strip(), strict=True)
                    if net.version == 4 and net.prefixlen == 32:
                        peers.append(str(net.network_address))
                        break
            except ValueError:
                continue
        targets = ', '.join(peers) if peers else f'{count} thiết bị'
        return f'Controller không còn cấp {targets}; agent đang chờ xác nhận trước khi gỡ.'
    if event == 'ROUTE CONFLICT':
        return 'LỖI: dải %s của %s đã thuộc về %s nên không áp dụng. Sửa ở Controller, nút Quyền.' % (data.get('route'), who(data), data.get('owner'))
    if event == 'PEER SYNCED':
        try:
            ip = str(ipaddress.IPv4Address(data.get('wg_ip')))
            return f'THÀNH CÔNG: đã thêm {who(data)}, AllowedIPs {cidrs(data.get("allowed_ips"))}.' if ip else ''
        except (ValueError, TypeError):
            return 'THÀNH CÔNG: đã thêm một thiết bị từ Controller.'
    if event == 'PEER IP UPDATED':
        try:
            ip = str(ipaddress.IPv4Address(data.get('wg_ip')))
            old = ', '.join(sorted(str(ipaddress.ip_network(x.strip(), strict=True))
                                   for x in data.get('old', '').split(',') if x.strip()))[:100]
            new = ', '.join(sorted(str(ipaddress.ip_network(x.strip(), strict=True))
                                   for x in data.get('new', '').split(',') if x.strip()))[:100]
            return f'THÀNH CÔNG: {who(dict(data, wg_ip=ip))} đang dùng AllowedIPs {new or "trống"} (trước đó {old or "trống"}).'
        except (ValueError, TypeError, AttributeError):
            return 'THÀNH CÔNG: đã đổi AllowedIPs của một thiết bị.'
    if event == 'CONTROLLER ENDPOINT':
        try:
            ip = str(ipaddress.IPv4Address(data.get('wg_ip')))
        except (ValueError, TypeError):
            return event
        value = endpoint(data.get('endpoint'))
        old = endpoint(data.get('old_endpoint'))
        if old and value:
            return f'THÀNH CÔNG: {who(dict(data, wg_ip=ip))} đổi địa chỉ từ {old} sang {value}.'
        return f'THÀNH CÔNG: {who(dict(data, wg_ip=ip))} nhận địa chỉ {value} từ Controller.' if value else f'{ip} đã nhận địa chỉ từ Controller.'
    if event == 'ROUTE REPORT UNSUPPORTED':
        return 'Controller chưa hỗ trợ nhận AllowedIPs; máy Windows gửi báo cáo kiểu cũ và thử lại sau 10 phút.'
    if event == 'ROUTE REPORT ENABLED':
        return 'Controller đã nhận AllowedIPs thực tế từ máy Windows.'
    if event in ('PLAN', 'SYNC OK'):
        counts = {k: v for k, v in data.items() if k in
                  ('add', 'update', 'remove', 'command_failures', 'unverified_peers', 'managed')
                  and type(v) is int and 0 <= v <= 1000000}
        return event + (' · ' + ', '.join(f'{k}={v}' for k, v in counts.items()) if counts else '')
    return str(event)[:100]


def when(line):
    """The time of a line of the file, or '' for a damaged one, which is then dropped."""
    try:
        return str(json.loads(line)[0])
    except (ValueError, TypeError, IndexError, KeyError):
        return ''


class Journal:
    def __init__(self, directory, max_bytes=262144):
        self.path = Path(directory) / 'agent-events.jsonl'
        self.max_bytes = max_bytes
        self.lock = threading.Lock()
        self.rows = deque(maxlen=100)
        for path in (self.path.with_suffix('.jsonl.1'), self.path):
            try:
                with path.open(encoding='utf-8') as f:
                    for line in f:
                        try:
                            when, message = json.loads(line)
                            if isinstance(when, str) and isinstance(message, str):
                                self.rows.append((when[:40], message[:300]))
                        except (ValueError, TypeError):
                            continue
            except OSError:
                pass

    def add(self, message):
        message = str(message)[:300]
        with self.lock:
            if self.rows and self.rows[-1][1] == message:
                return
            row = (timestamp(), message)
            self.rows.append(row)
            try:
                if self.path.exists() and self.path.stat().st_size >= self.max_bytes:
                    os.replace(self.path, self.path.with_suffix('.jsonl.1'))
                with self.path.open('a', encoding='utf-8') as f:
                    f.write(json.dumps(row, ensure_ascii=False) + '\n')
            except OSError:
                pass  # Logging must never interrupt gateway synchronization.

    def forget(self, before):
        """Delete lines from before this moment, given like the ones in the file."""
        with self.lock:
            self.rows = deque((r for r in self.rows if r[0] >= before), maxlen=100)
            for path in (self.path.with_suffix('.jsonl.1'), self.path):
                try:
                    lines = path.read_text(encoding='utf-8').splitlines()
                    kept = [line for line in lines if when(line) >= before]
                    if not kept:
                        path.unlink()
                    elif len(kept) < len(lines):
                        temporary = path.with_name(path.name + '.new')
                        temporary.write_text('\n'.join(kept) + '\n', encoding='utf-8')
                        os.replace(temporary, path)
                except OSError:
                    pass  # Not there, or the disk is full.

    def snapshot(self):
        with self.lock:
            return list(self.rows)


class Traffic:
    def __init__(self):
        self.previous = {}
        self.moment = None

    def sample(self, peers, moment):
        dt = moment - self.moment if self.moment is not None else 0
        rates, changes, current = {}, [], {}
        for key, peer in peers.items():
            rx, tx = peer['transfer_rx'], peer['transfer_tx']
            ep = endpoint(peer.get('endpoint'))
            current[key] = (rx, tx, ep)
            old = self.previous.get(key)
            if old and dt > 0 and rx >= old[0] and tx >= old[1]:
                rates[key] = {'rx_bps': (rx - old[0]) / dt, 'tx_bps': (tx - old[1]) / dt}
            else:
                rates[key] = {'rx_bps': None, 'tx_bps': None}
            if old and old[2] and ep and old[2] != ep:
                changes.append((key, old[2], ep))
        self.previous, self.moment = current, moment
        return rates, changes
