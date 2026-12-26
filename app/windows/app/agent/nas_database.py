"""Read-only view of the sync database, with a button to change the settings."""
from datetime import datetime, timedelta, timezone
from html import escape

import nas_console
import nas_switch
import nas_traffic_view as view
import store


def moment(value):
    return datetime.fromtimestamp(value, timezone(timedelta(hours=7))).strftime('%Y-%m-%d %H:%M:%S')


def device(saved, live, mode):
    """One device: what the Controller gave beside what WireGuard uses now, in the words of the overview."""
    given, using = view.networks(saved['allowed_ips'], saved['wg_ip']), view.networks(live.get('allowed_ips'), saved['wg_ip'])
    if not live:
        state = 'Chờ áp dụng' if mode == 'active' else 'Chỉ theo dõi'
    else:
        state = '✓ Khớp' if given == using else 'Khác: đang dùng ' + using
    name = live.get('name')
    return ('%s · %s' % (name, saved['wg_ip']) if name else saved['wg_ip'], given, view.networks(live.get('through')) or '—', live.get('wireguard') or saved['endpoint'] or 'Chưa có', state, moment(saved['updated']))


def page(live=()):
    """`live` are the peers of the overview, so that both pages say the same."""
    peers, events = store.snapshot()
    now = {p.get('public_key'): p for p in live} if isinstance(live, list) else {}
    config, mode = store.load_config(), store.setting('mode')
    def stat(label, value):
        return '<div class="stat"><small>%s</small><b>%s</b></div>' % (escape(label), escape(str(value)))
    def table(headers, rows, empty):
        if not rows:
            return '<p class="empty">%s</p>' % escape(empty)
        return ('<div class="scroll"><table><thead><tr>' + ''.join('<th>%s</th>' % escape(h) for h in headers) +
                '</tr></thead><tbody>' + ''.join('<tr>' + ''.join('<td>%s</td>' % escape(str(c)) for c in row) + '</tr>'
                                                 for row in rows) + '</tbody></table></div>')
    peers.sort(key=lambda p: tuple(map(int, p['wg_ip'].split('.'))))
    return ('<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>Cài đặt</title><style>' + nas_console.CSS + '</style></head><body><main><header><h1>Cài đặt</h1></header>'
            '<section class="panel"><div class="head"><h2>Kết nối</h2><form method="post" action="/settings/reopen" style="margin:0">'
            '<input type="hidden" name="csrf" value="' + nas_console.CSRF + '"><button>Sửa cài đặt</button></form></div><div class="stats">'
            + stat('Controller', '%s:%s' % (config['controller'], config['port']))
            + stat('Interface', '%s · %s' % (config['interface'], config['wg_ip']))
            + stat('Chế độ', 'Điều khiển WireGuard' if mode == 'active' else 'Chỉ theo dõi')
            + stat('Đồng bộ mỗi', '%s giây' % config['sync_interval'])
            + stat('Keepalive tới thiết bị', '%s giây' % config.get('persistent_keepalive', 25))
            + stat('Lưu lúc', moment(store.setting('installed_at'))) + '</div>'
            '<small>Bấm Sửa cài đặt sẽ tạm dừng đồng bộ cho tới khi bạn lưu hoặc hủy. Thiết bị hiện có vẫn hoạt động. Port WireGuard và keepalive đổi ở trang Tất cả interface.</small></section>' + nas_switch.panel().replace('%', '%%') +
            '<div id="live"><section class="panel"><div class="head"><h2>Thiết bị từ Controller (%d)</h2></div>' % len(peers)
            + table(('Thiết bị', 'AllowedIPs', 'Nhận từ Controller', 'Địa chỉ kết nối', 'Trạng thái', 'Đổi lần cuối'), [device(p, now.get(p['public_key'], {}), mode) for p in peers],
                    'Controller chưa cấp quyền cho thiết bị nào trên gateway này.')
            + '<small>“Nhận từ Controller” là các dải mà thiết bị đi qua máy này, theo config của nó.</small></section><section class="panel"><div class="head"><h2>Thay đổi gần đây</h2></div>'
            + table(('Thời gian', 'Nội dung'), [(moment(e['time']), e['event']) for e in events], 'Chưa có thay đổi.')
            + '</section></div>'
            '<script>setInterval(async()=>{if(document.hidden)return;try{const r=await fetch("/database",{cache:"no-store"});if(!r.ok)return;'
            'const a=document.getElementById("live"),b=new DOMParser().parseFromString(await r.text(),"text/html").getElementById("live"),s=getSelection();'
            'if(b&&a.innerHTML!==b.innerHTML&&(s.isCollapsed||!a.contains(s.anchorNode)))a.innerHTML=b.innerHTML}catch(e){}},5000)</script>'
            '</main></body></html>').encode()
