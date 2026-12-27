"""Why does this machine not connect? Looks at every part of its way with what the Controller already knows. Changes nothing."""
from contextlib import closing
import ipaddress
import time

import device_limit
import gateway_address
import gateway_port
import host
from modules.gateway_db import db_readonly
import peer_issue
from settings import Invalid
import version

RECENT = 180  # Seconds in which WireGuard repeats its handshake.


def ago(seconds):
    return '%d giây' % seconds if seconds < 120 else '%d phút' % (seconds // 60) if seconds < 7200 else '%d giờ' % (seconds // 3600) if seconds < 172800 else '%d ngày' % (seconds // 86400)


def look(data, ip, key, health, status, closed, journal, now=None):
    """{'steps': [{'name', 'ok', 'text'}], 'verdict'}. `ok`: True, False, or None for something to know."""
    now, steps = int(time.time()) if now is None else now, []

    def step(name, ok, text):
        steps.append({'name': name, 'ok': ok, 'text': text})
        return ok

    with closing(db_readonly()) as con:
        row = con.execute('SELECT role FROM gateways WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone()
        issued = next((r for r in peer_issue.rows(con) if r['public_key'] == key and r['wg_ip'] == ip), None)
        locked, until = key in peer_issue.paused(con), device_limit.limits(con).get(key, 0)
    if not row and not issued:
        raise Invalid('Máy này đã thay đổi hoặc không còn. Hãy tải lại trang.')
    gateway = bool(row) and row[0] in ('gateway', 'dual')
    kept = next((r for r in peer_issue.listed() if r['public_key'] == key), {})
    if locked:
        step('Quyền vào VPN', False, 'Đã hết hạn dùng nên bị khóa. Đặt hạn mới hoặc bấm Mở khóa.' if until and until <= now else 'Đang bị tạm khóa. Bấm Mở khóa ở mục Thiết bị.')
        return finish(steps)
    step('Quyền vào VPN', True, 'Không bị khóa' + (', dùng được tới hết ngày %s' % time.strftime('%d/%m/%Y', time.gmtime(until - 1 + 7 * 3600)) if until else ''))

    nets = peer_issue.live(data['interface']).get(key)
    if nets is None:
        step('WireGuard trên VPS', False, 'VPS không có máy này trên %s. Nếu máy được thêm ở nơi khác thì thêm lại ở đó.' % data['interface'])
        return finish(steps)
    step('WireGuard trên VPS', *((True, 'Có trên %s với IP %s' % (data['interface'], ip)) if any(str(n) == ip + '/32' for n in nets) else (False, 'IP %s trên %s đang thuộc về máy khác' % (ip, data['interface']))))
    udp = [c for c in closed or () if c.startswith('UDP')]
    if udp:
        step('Tường lửa của VPS', False, 'Đang chặn %s. Xem lệnh mở ở Cài đặt → Mở port.' % ', '.join(udp))

    seen = peer_issue.traffic(data['interface']).get(key, {})
    age = now - seen['handshake'] if seen.get('handshake') else None
    if age is None:
        reached = step('Kết nối tới VPS', False, 'Chưa kết nối lần nào từ khi interface trên VPS chạy. ' + ('Kiểm tra máy đó còn chạy và có Internet.' if gateway else 'Kiểm tra WireGuard trên thiết bị đã bật, config đúng máy này, và UDP của VPS đã mở ở nhà cung cấp.'))
    elif age > RECENT:
        reached = step('Kết nối tới VPS', False, 'Mất kết nối %s trước. Máy đang tắt, mất mạng, hoặc đã tắt VPN.' % ago(age))
    else:
        reached = step('Kết nối tới VPS', True, 'Bắt tay %s trước, từ %s' % (ago(max(0, age)), seen.get('endpoint') or 'không rõ'))
    if key in status.get('shared', ()):
        step('Dùng chung config', False, 'Có thể hai máy đang bật cùng một config: địa chỉ kết nối đổi qua đổi lại liên tục. Tạo config riêng cho từng máy.')

    (as_gateway if gateway else as_device)(data, ip, key, health, kept, step, reached)
    for line in journal[:3]:
        step('Lỗi trong nhật ký', None, line)
    return finish(steps)


def as_gateway(data, ip, key, health, kept, step, reached):
    g = next((g for g in health['gateways'] if g['wg_ip'] == ip), {})
    age, number = g.get('peer_report_age_seconds'), g.get('agent_version')
    if age is None or age > 15:
        step('Agent', False, ('Agent chưa báo về lần nào.' if age is None else 'Agent ngừng báo từ %s trước.' % ago(age)) + (' Tunnel vẫn chạy, nên hãy xem agent hoặc container trên máy đó, và TCP %d.' % data['port'] if reached else ' Sẽ tự báo lại khi máy đó kết nối được.'))
    else:
        step('Agent', True, 'Đang báo về, bản %s' % (number or 'chưa rõ'))
    if number and version.newer(version.VERSION, number):
        step('Phiên bản', None, 'Agent bản %s, VPS bản %s. Nên nâng agent.' % (number.replace('-win', ''), version.VERSION))
    wrong = [m for m in health['route_mismatches'] if m['gateway'] == ip]
    if wrong:
        step('Danh sách thiết bị', False, 'AllowedIPs chưa khớp với: ' + ', '.join(m['peer'] for m in wrong[:8]))
    elif age is not None and age <= 15:
        step('Danh sách thiết bị', True, 'Đang dùng đúng những gì đã lưu')
    problem = gateway_port.view(data)['ports'].get(ip, {}).get('problem') or gateway_address.view(data).get(ip, {}).get('problem')
    if problem:
        step('Đổi port hoặc IP', None, problem)


def as_device(data, ip, key, health, kept, step, reached):
    active = peer_issue.gateways(data)
    default = kept.get('gateway') or ''
    if kept.get('config') or kept.get('managed'):
        stored, own = peer_issue.stored(ip, key)[1], peer_issue.members(ip, key, active)
        default = peer_issue.follow_default(data, stored, own, active)[0]['gateway']
        if stored['gateway'] and default != stored['gateway'] and not kept.get('managed'):
            step('Config trên thiết bị', None, 'Gateway mặc định đã đổi sang %s sau khi tạo config. Mở lại QR / config trên thiết bị để dùng.' % default)
    if not default:
        return step('Đường ra gateway', None, 'Thiết bị không đi qua gateway nào.' if kept.get('config') or kept.get('managed') else 'Thiết bị được thêm ở nơi khác nên VPS không biết config của nó.')
    g, name = next((g for g in active if g['wg_ip'] == default), None), default
    if g is None:
        return step('Gateway', False, 'Gateway %s không còn hoạt động. Sửa thiết bị và chọn gateway khác.' % default)
    name = '%s (%s)' % (g['label'] or g['machine'] or 'Gateway', default)
    if not g['endpoint']:
        return step('Gateway', False, '%s đang mất kết nối với VPS, nên thiết bị không ra Internet qua đó được. Chẩn đoán gateway này trước.' % name)
    step('Gateway', True, '%s đang kết nối' % name)
    presence = health['peer_presence'].get(ip, {})
    route = presence.get('routes', {}).get(default)
    if default not in presence.get('gateways', ()):
        return step('Quyền trên gateway', False, 'Thiết bị chưa được cấp quyền trên %s. Mở Sửa quyền ở mục Thiết bị.' % name)
    if route and route['problem']:
        step('Gateway nhận thiết bị', False, 'Agent báo: ' + route['problem'])
    elif route and route['state'] in ('match', 'waiting'):
        step('Gateway nhận thiết bị', True, 'Đã có trên gateway' if route['state'] == 'match' else 'Gateway đang nhận, đợi vài giây')
    elif route and route['state'] in ('different', 'absent'):
        step('Gateway nhận thiết bị', False, 'Gateway chưa dùng đúng cấu hình đã lưu. Xem trang agent của nó.')
    else:
        step('Gateway nhận thiết bị', None, 'Chưa rõ vì agent của gateway không báo về. Chẩn đoán gateway này.')
    if reached:
        direct = presence.get('gateway_states', {}).get(default)
        step('Kết nối tới gateway', *{'online': (True, 'Thiết bị đang nối tới gateway'), 'offline': (False, 'Tới được VPS nhưng chưa bắt tay với gateway. Mở lại QR / config để có địa chỉ mới của gateway, và kiểm tra UDP trên router ở đó.')}.get(direct, (None, 'Gateway chưa báo trạng thái')))


def finish(steps):
    bad = next((s for s in steps if s['ok'] is False), None)
    return {'steps': steps, 'ok': bad is None, 'verdict': '%s: %s' % (bad['name'], bad['text']) if bad else 'Không thấy lỗi ở phía VPS và gateway.'}
