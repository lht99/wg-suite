"""The table of devices on the overview, the same for every interface.

WireGuard counts from this machine's side. The table shows the device's side, like the page of the VPS:
what this machine sent is what the device downloaded.
"""
from html import escape
import ipaddress
import math
import time

import nas_chain
from flow import traffic_sample, traffic_recent

CSS = """
.peer-dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#64748b;margin-right:8px;flex:none}
.peer-dot.connected{background:#4ade80;box-shadow:0 0 7px #4ade8070}
.peer-traffic{display:inline-block;width:8px;height:8px;border-radius:50%;background:#64748b;flex:none;margin-right:6px;vertical-align:middle}
.peer-traffic.active{background:#38bdf8;box-shadow:0 0 7px #38bdf880;filter:brightness(var(--traffic-light,1));animation:traffic-pulse var(--traffic-period,2s) ease-in-out infinite}
.ping-ms{display:inline-block;width:5ch;flex:none;text-align:center;font-variant-numeric:tabular-nums}
@keyframes traffic-pulse{0%,100%{opacity:.55}50%{opacity:1}}
.peer-tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px}
.peer-tools input{font:inherit;flex:1 1 180px;min-width:0;max-width:320px;background:#0e192a;color:#e4eaf4;border:1px solid #3a506c;border-radius:8px;padding:6px 10px}
.peer-tools button{padding:6px 12px;border-radius:20px;font-size:13px}.peer-tools button[aria-pressed=true]{background:#1d4f7c;border-color:#4b93cf}
.devices td{vertical-align:middle}.devices td>small{display:block;font-size:12px}.devices .who{display:flex;align-items:center}
.devices b{font-weight:600}.devices .num{white-space:nowrap;font-variant-numeric:tabular-nums}.devices .num span{display:inline-block;min-width:84px}
.devices .idle{color:#71819a}.devices .vps td{background:#16283f}.same{color:#7ce5b5}.differs{color:#ffd18c}
.devices .open{all:unset;cursor:pointer;font-weight:600}.devices .open:focus-visible{outline:2px solid #60a5fa;outline-offset:2px;border-radius:4px}.devices .open::before{content:"▸";display:inline-block;width:14px;color:#91c5ff}.devices .open[aria-expanded=true]::before{content:"▾"}
.devices tr[data-on]{cursor:pointer}.devices .more td{background:#0e192a;cursor:auto}.devices dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 16px;margin:2px 0}.devices dt{color:#9baac0}.devices dd{margin:0;overflow-wrap:anywhere;user-select:all}
@media(max-width:760px){.devices thead{display:none}.devices table,.devices tbody{display:block}
.devices tr{display:grid;grid-template-columns:1fr 1fr;gap:6px 12px;padding:11px 12px;border-bottom:1px solid #26354a}.devices tbody tr:last-child{border-bottom:0}
.devices td{display:block;padding:0;border:0;background:none!important}.devices .num span{min-width:0;margin-right:8px}
.devices td[data-label]::before{content:attr(data-label);display:block;font-size:11px;color:#9baac0}}
"""

ADDRESSES = (('wireguard', 'Đang dùng'), ('controller', 'Controller báo'), ('saved', 'Đã lưu'))


def amount(value, units, step=1024):
    if not isinstance(value, (int, float)) or value < 0:
        return '—'
    for unit in units:
        if value < step or unit == units[-1]:
            return f'{value:.1f} {unit}'
        value /= step


def speed(value):
    return amount(value, ('B/s', 'KB/s', 'MB/s', 'GB/s'))


def size(value):
    return amount(value, ('B', 'KB', 'MB', 'GB', 'TB'))


def networks(value, ip=''):
    """AllowedIPs as every page writes them: the address of the device first, then the rest in order."""
    parts = {n.strip() for n in str(value or '').split(',') if n.strip()}
    return ', '.join(sorted(parts, key=lambda n: (n != str(ip) + '/32', n)))


def situation(p):
    """(class of the dot, words)"""
    if p.get('traffic_active') is True:
        return 'flow' if p.get('connected') else '', 'Đang truyền dữ liệu'
    if p.get('connected'):
        return 'connected', 'Đã kết nối'
    return '', 'Mất kết nối' if p.get('handshake') else 'Chưa kết nối lần nào'


def light_style(rate):
    """Initial values match WGTraffic before the first live sample."""
    level = min(1, math.log10(1 + rate) / 6)
    return f' style="--traffic-period:{2.8 - 2.45 * level:.2f}s;--traffic-light:{0.65 + 0.65 * level:.2f}"'


def indicator(p):
    css, words = situation(p)
    rate = (p.get('rx_bps') or 0) + (p.get('tx_bps') or 0)
    dot = 'peer-dot' + (' connected' if css else '')
    active = p.get('traffic_active') is True
    traffic = 'peer-traffic' + (' active' if active else '')
    style = light_style(rate) if active else ''
    ms = (p.get('link') or {}).get('ping_ms') if p.get('connected') else None
    label = str(min(999, round(ms))) + ' ms' if type(ms) in (int, float) else '-'
    return (f'<span class="{dot}" title="{words}"></span>'
            f'<span class="{traffic}" title="Lưu lượng RX/TX"{style}></span>'
            f'<small class="ping-ms">{label}</small>')


def comparison(p):
    """match, different, or unknown when the Controller or the saved copy has no address yet."""
    values = [p.get(k) for k, _ in ADDRESSES]
    return 'unknown' if not all(values) else 'match' if len(set(values)) == 1 else 'different'


def address(p):
    now = p.get('wireguard') or p.get('endpoint') or ''
    if not now:
        return '<span class="idle">Chưa có</span>'
    result = '<span>' + escape(str(now)) + '</span>'
    try:
        inside = not ipaddress.ip_address(str(now).rpartition(':')[0].strip('[]')).is_global
    except ValueError:
        inside = False
    if inside:
        result += '<small>Mạng nội bộ</small>'
    kind = 'unknown' if p.get('is_controller') else comparison(p)
    if kind == 'match':
        result += '<small class="same">✓ Khớp tất cả</small>'
    elif kind == 'different':
        result += '<small class="differs">Lệch: ' + escape(', '.join(label for k, label in ADDRESSES[1:] if p[k] != now)) + '</small>'
    return result


def pair(down, up, show, quiet=False):
    return '<td class="num' + (' idle' if quiet else '') + '" data-label="%s" data-flow><span>↓ ' + show(down) + '</span> <span>↑ ' + show(up) + '</span></td>'


def details(p, now):
    """Everything known about one device, shown when it is opened."""
    stamp, last = p.get('handshake') or 0, p.get('activity') or 0
    items = [('AllowedIPs', networks(p.get('allowed_ips'), p.get('ip')))]
    if p.get('through'):
        items.append(('Nhận từ Controller', networks(p['through'])))
    items.append(('Public key', p.get('public_key')))
    items += [] if comparison(p) != 'different' else [('Địa chỉ ' + label.replace('Đ', 'đ'), p.get(k) or (p.get('endpoint') if k == 'wireguard' else '')) for k, label in ADDRESSES if k in p or k == 'wireguard']
    if p.get('keepalive') is not None:
        items.append(('Keepalive', 'tắt' if str(p['keepalive']) in ('off', '0') else str(p['keepalive']) + ' giây'))
    items.append(('Bắt tay', nas_chain.ago(max(0, now - stamp)) if stamp > 0 else 'chưa có'))
    if last:
        items.append(('Có dữ liệu', nas_chain.ago(max(0, now - last))))
    items.append(('Máy này nhận / gửi', size(p.get('rx')) + ' / ' + size(p.get('tx'))))
    return '<dl>' + ''.join('<dt>' + escape(k) + '</dt><dd>' + escape(str(v or '—')) + '</dd>' for k, v in items) + '</dl>'


def row(p, now):
    ip, given = str(p.get('ip') or ''), str(p.get('name') or '')
    title = 'Controller (VPS)' if p.get('is_controller') else given or ip or str(p.get('allowed_ips') or '') or str(p.get('key')) + '…'
    extra = [n.strip() for n in str(p.get('allowed_ips') or '').split(',') if n.strip() not in ('', ip + '/32')] if ip else []
    css, words = situation(p)
    stamp = p.get('handshake')
    known = isinstance(stamp, (int, float)) and stamp > 0
    down, up = p.get('tx_bps'), p.get('rx_bps')
    key = escape(str(p.get('public_key') or p.get('key') or ip), quote=True)
    return ('<tr data-key="' + key + '"' + (' class="vps"' if p.get('is_controller') else '') + ' data-on="' + str(int(bool(css))) + '" data-find="' + escape(f'{title} {ip}'.lower()) + '">'
            + '<td><div class="who">' + indicator(p) + '<div><button type="button" class="open" aria-expanded="false">' + escape(title) + '</button>'
            + ('<br><small>' + escape(ip) + '</small>' if ip and ip != title else '')
            + ('<br><small>Nhận từ Controller: ' + escape(networks(p['through'])) + '</small>' if p.get('through') else '')
            + ('<br><small>Dải thêm: ' + escape(', '.join(extra)) + '</small>' if extra else '') + '</div></div></td>'
            + '<td data-label="Trạng thái">' + words + ('<small>Bắt tay ' + escape(nas_chain.ago(max(0, now - stamp))) + '</small>' if known else '') + '</td>'
            + '<td data-label="Địa chỉ kết nối">' + address(p) + '</td>'
            + pair(down, up, speed, not (down or up)) % 'Tốc độ' + pair(p.get('tx'), p.get('rx'), size) % 'Đã tải xuống / tải lên' + '</tr>'
            + '<tr class="more" hidden><td colspan="5">' + details(p, now) + '</td></tr>')


def order(p):
    ip = str(p.get('ip') or '')
    return not p.get('is_controller'), not ip, [int(n) for n in ip.split('.') if n.isdigit()]


def render(peers, now=None):
    if isinstance(peers, dict):
        return '<p class="empty">Không đọc được WireGuard: ' + escape(str(peers.get('error'))) + '</p>'
    if not peers:
        return '<p class="empty">Interface này chưa có thiết bị nào.</p>'
    now, peers = time.time() if now is None else now, [p for p in peers if isinstance(p, dict)]
    return ('<div class="scroll devices"><table><thead><tr>'
            + ''.join('<th>' + h + '</th>' for h in ('Thiết bị', 'Trạng thái', 'Địa chỉ kết nối', 'Tốc độ', 'Đã tải xuống / tải lên'))
            + '</tr></thead><tbody>' + ''.join(row(p, now) for p in sorted(peers, key=order)) + '</tbody></table></div>')


def plain(rows):
    """Rows of the interface reader, for an interface that this agent does not manage."""
    result = []
    for p in rows:
        nets = [n.strip() for n in str(p['allowed_ips']).split(',')]
        ip = next((n[:-3] for n in nets if n.endswith('/32')), '')
        marks = traffic_sample(('plain', p['public_key']), time.monotonic(), (p['rx'], p['tx']))
        result.append({'key': p['public_key'][:12], 'public_key': p['public_key'], 'activity': p.get('activity'), 'keepalive': p.get('keepalive'), 'ip': ip, 'allowed_ips': p['allowed_ips'], 'endpoint': p['endpoint'], 'handshake': p['handshake'], 'rx': p['rx'], 'tx': p['tx'],
                       'traffic_active': traffic_recent(time.monotonic(), *marks),
                       'rx_bps': p.get('rx_bps'), 'tx_bps': p.get('tx_bps'), 'online': p['online_estimate'], 'connected': p['connected_estimate']})
    return result
