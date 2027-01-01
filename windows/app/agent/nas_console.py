"""Authenticated web console. No shell commands or network configuration writes."""
import hmac
from datetime import datetime, timedelta, timezone
from html import escape
import secrets
import re
import time
from urllib.parse import parse_qs, urlsplit
import nas_chain
import version
import nas_traffic_view as traffic

CSRF = secrets.token_urlsafe(32)


CSS = '''
*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;background:#0b1220;color:#e4eaf4;font:15px/1.5 system-ui,sans-serif}
main{max-width:1120px;margin:auto;padding:24px 18px 40px}a{color:#91c5ff;text-decoration:none}a:hover{text-decoration:underline}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:18px}
h1,h2,p{margin:0}h1{font-size:clamp(24px,4vw,34px);letter-spacing:-.04em}h2{font-size:17px;letter-spacing:-.02em}
.muted,small{color:#9baac0}.panel{background:#131f32;border:1px solid #293950;border-radius:14px;padding:18px;margin:14px 0;box-shadow:0 6px 20px #0002}
.tools{justify-content:flex-start!important;margin:12px 0 0}.head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:12px 0}
.stat{background:#0e192a;border:1px solid #28384e;border-radius:10px;padding:10px 12px;overflow-wrap:anywhere}
.stat small{display:block;font-size:12px}.where{grid-column:span 2}.where div{display:flex;gap:10px;align-items:baseline}.where span{color:#9baac0;font-size:12px;min-width:62px}.stat b{font-size:16px}.pill{border-radius:20px;background:#183b35;color:#7ce5b5;padding:4px 10px;font-size:12px}
pre.event{white-space:pre-wrap;overflow-wrap:anywhere;background:#0e192a;border:1px solid #28384e;border-radius:8px;padding:10px 12px;user-select:all}
form{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}button{font:inherit;border:1px solid #3a506c;border-radius:9px;background:#22344d;color:#e4eaf4;padding:8px 13px;cursor:pointer}
button:hover{background:#304865}button[value=resume]{background:#12664f;border-color:#24876c}
select{font:inherit;background:#22344d;color:#e4eaf4;border:1px solid #3a506c;border-radius:8px;padding:6px}
.scroll{overflow:auto;border:1px solid #293950;border-radius:10px}.logs{max-height:300px;overscroll-behavior:contain}
table{width:100%;border-collapse:collapse;text-align:left;font-size:13px}th,td{padding:9px 12px;border-bottom:1px solid #26354a;vertical-align:top}
th{background:#1b2a40;color:#aab9ce;font-weight:600;position:sticky;top:0;z-index:1;white-space:nowrap}
tbody tr:nth-child(even){background:#182438}tbody tr:hover{background:#20314a}tbody tr:last-child td{border-bottom:0}
td{overflow-wrap:anywhere}.time{white-space:nowrap;color:#9baac0;font-variant-numeric:tabular-nums}.event{font-family:ui-monospace,monospace;color:#dce8fa}
details{margin-top:4px}summary{cursor:pointer;color:#91c5ff;font-size:12px}.empty{padding:14px;color:#9baac0}
@media(max-width:820px){input,select{font-size:16px!important}button{min-height:38px}}
@media(max-width:600px){main{padding:12px 9px}.panel{padding:12px}th,td{padding:8px}.time{white-space:normal}.logs{max-height:260px}}
'''


FILTER = '''
const selecting=box=>{const s=getSelection();return !s.isCollapsed&&box.contains(s.anchorNode)};
let peerShow='';const peerOpen=new Set();
function filterPeers(){
  const find=document.getElementById('peer-find').value.trim().toLowerCase(),count={'':0,'1':0,'0':0};let shown=0;
  const box=document.getElementById(document.getElementById('live-peers').hidden?'other-peers':'live-peers');
  for(const tr of box.querySelectorAll('tr[data-on]')){
    const match=tr.dataset.find.includes(find);if(match){count['']++;count[tr.dataset.on]++}
    tr.hidden=!match||(peerShow!==''&&tr.dataset.on!==peerShow);if(!tr.hidden)shown++;
    const open=peerOpen.has(tr.dataset.key);tr.nextElementSibling.hidden=tr.hidden||!open;tr.querySelector('.open').setAttribute('aria-expanded',open);
  }
  const rows=box.querySelectorAll('tr[data-on]').length;
  document.getElementById('peer-none').hidden=!rows||shown>0;
  const list=box.querySelector('.devices');if(list)list.hidden=!shown;
  document.querySelectorAll('[data-show]').forEach(b=>{b.setAttribute('aria-pressed',b.dataset.show===peerShow);b.querySelector('span').textContent=count[b.dataset.show]});
}
document.getElementById('peer-find').addEventListener('input',filterPeers);
document.getElementById('peer-tools').addEventListener('click',e=>{const b=e.target.closest('[data-show]');if(b){peerShow=b.dataset.show;filterPeers()}});
for(const id of ['live-peers','other-peers'])document.getElementById(id).addEventListener('click',e=>{
  const tr=e.target.closest('tr[data-on]'),marked=getSelection();if(!tr||(!e.target.closest('.open')&&!marked.isCollapsed&&tr.contains(marked.anchorNode)))return;
  const key=tr.dataset.key;peerOpen.has(key)?peerOpen.delete(key):peerOpen.add(key);filterPeers();
});
filterPeers();
let flowing={},flowLine=null,flowOf='';
const amount=n=>{if(n===null)return '—';const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(1)+' '+u[i]};
function showFlow(){  // This machine sent what the device downloaded.
  const box=document.getElementById(document.getElementById('live-peers').hidden?'other-peers':'live-peers');
  for(const tr of box.querySelectorAll('tr[data-on]')){
    const f=flowing[tr.dataset.key];
    WGTraffic.update(tr.querySelector('.peer-traffic'),f?.[4],f?.[2],f?.[3]);
    if(!f)continue;const [speed,total]=tr.querySelectorAll('[data-flow]'),put=(td,down,up,after)=>{const s=td.querySelectorAll('span');s[0].textContent='↓ '+down+after;s[1].textContent='↑ '+up+after};
    put(speed,amount(f[3]),amount(f[2]),f[3]===null?'':'/s');speed.classList.toggle('idle',!(f[2]||f[3]));put(total,amount(f[1]),amount(f[0]),'');
  }
}
function listen(){  // Only while someone looks. The agent sends new numbers every second.
  const name=document.getElementById('wg-interface').value||document.getElementById('wg-interface').dataset.current;
  if(document.hidden||name!==flowOf){flowLine?.close();flowLine=null;flowing={}}
  if(document.hidden||flowLine&&flowLine.readyState!==2)return;
  flowOf=name;flowLine=new EventSource('__WEB_BASE__/api/v1/flow?interface='+encodeURIComponent(name));flowLine.onmessage=e=>{const now=JSON.parse(e.data);flowing=now;showFlow()};
}
document.addEventListener('visibilitychange',listen);document.getElementById('wg-interface').addEventListener('change',listen);setInterval(listen,3000);listen();
'''


# Steps and changes that happen by themselves all day. They stay in the full log.
ROUTINE = re.compile(r'Đồng bộ xong: |Đồng bộ: |Đang (đặt cho|thêm|gỡ) |Đã đăng nhập Controller|Controller đã nhận AllowedIPs|(SYNC OK|PLAN)( ·|$)'
                     r'|.* đổi địa chỉ(: \S+ → \S+$| từ \S+ sang )|THÀNH CÔNG: .* nhận địa chỉ |\S+ đã nhận địa chỉ từ Controller')


def notable(events, limit=5):
    """The newest events worth reading, each message once. A return to normal counts only after trouble."""
    kept, failed = [], False
    for when, event in events:
        event = str(event)
        if event == 'Đồng bộ: có lỗi':
            failed = True
        elif event == 'Đồng bộ: bình thường' and failed:
            failed = False
        elif ROUTINE.match(event):
            continue
        kept = [k for k in kept if k[1] != event] + [(when, event)]
    return kept[-limit:][::-1]


def page(state, peers, events, paused, mode, install_enabled=True, cli_result='', inspection=(None, None)):
    def e(value):
        return escape(str(value if value is not None else '—'))

    def stat(label, value):
        return '<div class="stat"><small>' + e(label) + '</small><b>' + e(value) + '</b></div>'

    def timestamp(value):
        if not isinstance(value, (int, float)) or value <= 0:
            return 'Chưa có'
        try:
            return datetime.fromtimestamp(value, timezone(timedelta(hours=7), 'GMT+7')).strftime('%Y-%m-%d %H:%M GMT+7')
        except (ValueError, OverflowError, OSError):
            return 'Không rõ'

    def table(headers, rows, extra=''):
        if not rows:
            return '<p class="empty">Chưa có dữ liệu.</p>'
        return ('<div class="scroll ' + extra + '"><table><thead><tr>'
                + ''.join('<th>' + e(h) + '</th>' for h in headers)
                + '</tr></thead><tbody>' + ''.join(rows) + '</tbody></table></div>')

    cards = stat('Chế độ', mode) + stat('Đồng bộ', 'Tạm dừng' if paused else state.get('status', 'unknown'))
    connection = state.get('server_connection', {})
    attempt = connection.get('attempt', 0)
    server = ('Chưa xác nhận' if not attempt or not 0 <= time.time() - attempt <= connection.get('max_age', 120)
              else 'Đã kết nối' if connection.get('ok') else 'Lỗi kết nối / xác thực')
    cards += stat('Kết nối Controller', server)
    cards += stat('Thiết bị đã kết nối', sum(bool(p.get('connected')) for p in peers) if isinstance(peers, list) else '—')
    for key, label in (('updated_at', 'Cập nhật'), ('export_observed_at', 'Nhận danh sách lúc'), ('step', 'Bước'), ('error', 'Lỗi')):
        if state.get(key):
            cards += stat(label, timestamp(state[key]) if key.endswith('_at') else state[key])
    planned = state.get('planned')
    if isinstance(planned, dict):
        cards += stat('Kế hoạch', ' · '.join(str(k) + ': ' + str(v) for k, v in planned.items()))

    link, offer = state.get('controller') or {}, state.get('update')
    wakes = state.get('wake') or []
    wake = ('<section class="panel"><div class="head"><h2>Bật máy từ xa (WoL)</h2><span class="pill">Đang bật · ' + e(len(wakes)) + ' máy</span></div>'
            + table(['Máy trong mạng LAN', 'MAC', 'Lần bật gần nhất'], ['<tr><td>' + e(name) + '</td><td>' + e(mac.upper()) + '</td><td>' + ('LỖI ' + e(timestamp(at)) + ': ' + e(problem) if problem else 'Đã gửi tín hiệu ' + e(timestamp(at)) if at else 'Chưa bật lần nào') + '</td></tr>' for name, mac, at, problem in wakes])
            + '<small>Controller nhờ gateway này gửi tín hiệu. Bấm bật ở Controller: Thiết bị → Bật máy (WoL).</small></section>') if wakes else ''
    update = '<section class="panel" style="border-color:#8a6a24"><p>' + e(state['moving']) + '</p></section>' if state.get('moving') else ''
    if offer:
        new = e(offer['version'])
        update += '<section class="panel" style="border-color:#24876c"><div class="head"><h2>Có bản ' + new + '</h2>' + ('<button type="button" data-update' + (' disabled' if offer['state'] else '') + '>Cập nhật</button>' if offer['button'] else '') + '</div>'
        if offer['vps_first']:
            update += '<p>Nâng VPS lên bản ' + new + ' trước, rồi mới tới máy này.</p>'
        if offer['button']:
            update += '<p>' + (e(offer['text']) or 'Tải từ Controller rồi tự cài. Khóa và cài đặt được giữ, tunnel không bị tắt. Nếu bản mới không chạy được, bản cũ tự chạy lại.') + '</p>'
        elif offer['windows']:
            update += '<p>VPS lên bản mới thì ở đây có nút <b>Cập nhật</b>.</p>'
        else:
            update += '<p>Trong stack, sửa dòng này, bật Re-pull image rồi cập nhật. Giữ nguyên <code>volumes</code>, tunnel vẫn chạy.</p><pre class="event">    image: ' + e(offer['image']) + '</pre>'
        update += '</section>'
    recent = [tuple(i) if isinstance(i, (list, tuple)) and len(i) == 2 else ('', i) for i in list(events)[-100:]]
    def log_rows(items):
        return ['<tr><td class="time">' + e(when) + '</td><td class="event">' + e(event) + '</td></tr>' for when, event in items]
    news = log_rows(notable(recent))
    return ('''<!doctype html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Windows Agent</title><style>'''
        + CSS + traffic.CSS + nas_chain.CSS + '''</style></head><body><main><header><div><small>Máy Windows · Gateway</small><h1>Tổng quan</h1></div>
''' + '<span class="pill">Phiên bản ' + e(version.VERSION.replace('-win', '')) + '</span></header>'
        + '<div id="live-update">' + update + '</div>'
        + '<section class="panel" id="live-sync"><h2>Đường đồng bộ và nhật ký</h2>'
        + nas_chain.sync_rows(state.get('sync_paths')) + '</section>'
        + '<section class="panel"><div class="head"><h2>Kết nối tới Controller</h2></div><div class="stats" id="live-link">'
        + '<div class="stat where"><small>Controller và VPS</small><div><span>Controller</span><b>' + e(link.get('address') or '—') + '</b></div><div><span>VPS</span><b>' + e(link.get('endpoint') or 'Không đi qua tunnel này') + '</b></div></div>'
        + stat('Phiên bản Controller', link.get('version') or 'Chưa rõ')
        + stat('Trạng thái', server)
        + stat('Bắt tay với VPS', nas_chain.ago(max(0, time.time() - link['handshake'])) if link.get('handshake') else 'Chưa có')
        + stat('Máy này', '%s · %s' % (state.get('interface') or '—', link.get('wg_ip') or '—')) + '</div></section>'
        + '<section class="panel" id="status"><div class="head"><h2>Từ Controller tới Internet</h2><span class="pill">Chỉ quản trị</span></div>'
        + '<div id="live-chain">' + nas_chain.render(nas_chain.links(state, peers, paused, inspection[0],
            inspection[1] is not None), inspection[1]) + '</div>'
        + '<div class="head tools"><button type="button" data-agent="start"' + ('' if paused else ' hidden') + '>Tiếp tục đồng bộ</button>'
        + '<button type="button" data-agent="stop"' + (' hidden' if paused else '') + '>Tạm dừng đồng bộ</button>'
        + '<button type="button" data-agent="restart">Kết nối lại VPS</button>'
        + ('<label style="display:flex;align-items:center;gap:6px;margin-left:auto"><input type="checkbox" data-auto'
           + (' checked' if state.get('auto_update') else '') + '> Tự cập nhật từ Controller</label>' if state.get('auto_update_supported') else '')
        + '</div>'
        + '<details><summary>Chẩn đoán</summary><div class="stats" id="live-stats">' + cards + '</div>'
        + '<div class="head tools"><button type="button" data-agent="status">Trạng thái</button>'
        + '<button type="button" data-agent="debug">So sánh endpoint</button>'
        + '</div></details>'
        + '<div id="agent-result" role="status"></div>'
        + ('<pre class="event">' + e(cli_result) + '</pre>' if cli_result else '') + '</section>'
        + '<div id="live-wake">' + wake + '</div><section class="panel"><div class="head"><h2>Thiết bị</h2>'
        + '<label>Interface <select id="wg-interface" data-current="' + e(state.get('interface')) + '"></select></label></div>'
        + '<div class="peer-tools" id="peer-tools"><input type="search" id="peer-find" placeholder="Tìm tên hoặc IP" aria-label="Tìm thiết bị">'
        + ''.join('<button type="button" data-show="' + k + '" aria-pressed="' + ('true' if not k else 'false') + '">' + v + ' <span></span></button>'
                  for k, v in (('', 'Tất cả'), ('1', 'Đã kết nối'), ('0', 'Mất kết nối'))) + '</div>'
        + '<div id="live-peers">' + traffic.render(peers) + '</div><div id="other-peers" hidden></div>'
        + '<p class="empty" id="peer-none" hidden>Không có thiết bị nào khớp.</p>'
        + '<small>↓ là thiết bị tải xuống, ↑ là thiết bị tải lên. Chấm xanh lá: có bắt tay trong 3 phút qua; xanh dương: đang truyền cả hai chiều. Bấm vào một thiết bị để xem AllowedIPs, khóa và các tham số.</small></section>'
        + '<section class="panel"><div class="head"><h2>Sự kiện đáng chú ý</h2></div><div id="live-logs">'
        + ('<table><tbody>' + ''.join(news) + '</tbody></table>' if news else '<p class="empty">Không có gì cần chú ý.</p>')
        + '<details><summary>Nhật ký đầy đủ (' + str(len(recent)) + ')</summary>'
        + table(['Thời gian', 'Sự kiện'], log_rows(recent[::-1]), 'logs') + '</details></div></section></main><script src="__WEB_BASE__/suite.js"></script><script>' + FILTER + 'setInterval(async()=>{if(document.hidden)return;try{'
        'const r=await fetch("__WEB_BASE__/console",{cache:"no-store"});if(r.status===401)return top.location.assign("__WEB_BASE__/");if(!r.ok)return;'
        'const doc=new DOMParser().parseFromString(await r.text(),"text/html");'
        'for(const id of ["live-update","live-sync","live-link","live-chain","live-stats","live-wake","live-peers","live-logs"]){const a=document.getElementById(id),b=doc.getElementById(id);'
        'if(!a||!b||a.innerHTML===b.innerHTML||(id==="live-peers"&&selecting(a)))continue;const held=a.contains(document.activeElement)&&document.activeElement.closest("tr[data-key]")?.dataset.key;'
        'const open=[...a.querySelectorAll("details")].map(d=>d.open),box=a.querySelector(".scroll"),top=box?box.scrollTop:0,left=box?box.scrollLeft:0;'
        'const lights=new Map([...a.querySelectorAll("tr[data-key]")].map(t=>[t.dataset.key,t.querySelector(".peer-traffic")]));'
        'a.innerHTML=b.innerHTML;for(const t of a.querySelectorAll("tr[data-key]")){const l=lights.get(t.dataset.key);if(l)t.querySelector(".peer-traffic")?.replaceWith(l)}'
        'a.querySelectorAll("details").forEach((d,i)=>{d.open=!!open[i]});'
        'const next=a.querySelector(".scroll");if(next){next.scrollTop=top;next.scrollLeft=left}if(held)[...a.querySelectorAll("tr[data-key]")].find(t=>t.dataset.key===held)?.querySelector(".open").focus({preventScroll:true})}filterPeers();showFlow()}catch(e){}},5000)</script>'
        + '''<script>
        const csrf=''' + "'" + CSRF + "'" + ''';
        document.getElementById('live-update').addEventListener('click',async e=>{
          const b=e.target.closest('[data-update]');if(!b)return;
          if(!confirm('Cập nhật agent trên máy này? Đồng bộ dừng khoảng một phút, tunnel vẫn chạy.'))return;
          b.disabled=true;b.textContent='Đang tải…';
          const r=await fetch('__WEB_BASE__/api/v1/agent/control',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({action:'update'})});
          if(!r.ok){b.disabled=false;b.textContent='Thử lại';let e;try{e=await r.json()}catch{e={error:`Phản hồi không hợp lệ (${r.status})`}}alert(e.error||`Lỗi ${r.status}`)}
        });
        document.querySelectorAll('[data-auto]').forEach(box=>box.addEventListener('change',async()=>{
          const r=await fetch('__WEB_BASE__/api/v1/agent/control',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({action:box.checked?'auto-update-on':'auto-update-off'})});
          if(!r.ok){box.checked=!box.checked;let e;try{e=await r.json()}catch{e={error:`Phản hồi không hợp lệ (${r.status})`}}alert(e.error||`Lỗi ${r.status}`)}
        }));
        document.querySelectorAll('[data-agent]').forEach(button=>button.addEventListener('click',async()=>{
          const action=button.dataset.agent, out=document.getElementById('agent-result');
          const control=['start','stop','restart'].includes(action);
          if(control && !confirm('Xác nhận thao tác đồng bộ?'))return;
          button.disabled=true;out.textContent='Đang tải…';
          try{
            const options=control?{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},
              body:JSON.stringify({action})}:{cache:'no-store'};
            const r=await fetch('__WEB_BASE__/api/v1/agent/'+(control?'control':action),options);
            let data;try{data=await r.json()}catch{throw Error(`Phản hồi không hợp lệ (${r.status})`)};if(!data||typeof data!=='object'||Array.isArray(data))throw Error(`Phản hồi không hợp lệ (${r.status})`);
            if(!r.ok)throw Error(data.error||r.status);
            out.replaceChildren();
            const table=(headers,rows)=>{
              const t=document.createElement('table');
              for(const cells of [headers,...rows]){
                const tr=document.createElement('tr');
                for(const value of cells){const td=document.createElement('td');td.textContent=String(value??'—');tr.append(td)}
                t.append(tr);
              }
              const wrap=document.createElement('div');wrap.className='scroll';wrap.append(t);out.append(wrap);
            };
            if(action==='debug')table(['Thiết bị','Public key','AllowedIPs','Đang dùng','Controller báo','Đã lưu','Kết quả'],
              data.peers.map(p=>[p.name,p.public_key,String(p.allowed_ips||'').split(',').join(', '),p.wireguard,p.controller,p.saved,
                {match:'Khớp tất cả',different:'Lệch'}[p.comparison]||'Chưa đủ để so sánh']));
            else if(action==='status')table(['Chế độ','Đồng bộ','Interface','Thiết bị'],
              [[data.mode,data.paused?'Tạm dừng':data.state.status,data.state.interface,
                Array.isArray(data.peers)?data.peers.length:'Chưa đọc được']]);
            else{out.textContent='Đã nhận. Đang cập nhật…';setTimeout(()=>location.reload(),1500)}
          }catch(e){out.textContent='Lỗi: '+e.message}finally{button.disabled=false}
        }));
        </script>
        <script>
        (()=>{
          const select=document.getElementById('wg-interface'), primary=document.getElementById('live-peers'),
                other=document.getElementById('other-peers'), current=select.dataset.current;
          let busy=false;
          async function discover(){
            try{
              const r=await fetch('__WEB_BASE__/api/v1/interfaces',{cache:'no-store'});if(!r.ok)throw Error();
              let data;try{data=await r.json()}catch{throw Error(`Phản hồi không hợp lệ (${r.status})`)};if(!data||typeof data!=='object'||Array.isArray(data))throw Error(`Phản hồi không hợp lệ (${r.status})`);const {interfaces}=data, previous=select.value||current;
              select.replaceChildren(...interfaces.map(n=>new Option(n,n)));
              if(interfaces.includes(previous))select.value=previous;
              else if(interfaces.includes(current))select.value=current;
              await load();
            }catch(e){if(!select.options.length)select.add(new Option('Không đọc được',''))}
          }
          async function load(){
            const name=select.value;
            primary.hidden=name!==current;other.hidden=name===current;filterPeers();
            if(name===current||!name)return;
            try{
              const r=await fetch('__WEB_BASE__/console/peers?interface='+encodeURIComponent(name),{cache:'no-store'});
              if(!r.ok)throw Error('Không đọc được interface');
              const text=await r.text();if(select.value!==name||selecting(other))return;
              other.innerHTML=text;filterPeers();showFlow();
            }catch(e){if(select.value===name)other.textContent=e.message}
          }
          select.addEventListener('change',load);
          discover();
          setInterval(async()=>{if(document.hidden||busy)return;busy=true;
            try{await discover()}finally{busy=false}},2000);
        })();
        </script></body></html>''').encode('utf-8')



def send(handler, code, body=b'', location=None):
    import nas_web
    body = nas_web.expand(body)
    handler.send_response(code)
    handler.send_header('Cache-Control', 'no-store')
    handler.send_header('X-Content-Type-Options', 'nosniff')
    handler.send_header('X-Frame-Options', 'SAMEORIGIN')
    handler.send_header('Content-Type', 'text/html; charset=utf-8')
    if location:
        handler.send_header('Location', nas_web.url(location))
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    if body:
        handler.wfile.write(body)


def action(handler, expected, set_pause):
    if not hmac.compare_digest(handler.headers.get('Authorization', ''), expected):
        return send(handler, 401)
    if handler.path != '/console/action':
        return send(handler, 404)
    origin = handler.headers.get('Origin')
    if origin:
        parsed = urlsplit(origin)
        if parsed.scheme not in ('http', 'https') or parsed.netloc != handler.headers.get('Host'):
            return send(handler, 403)
    if handler.headers.get('Content-Type', '').split(';')[0] != 'application/x-www-form-urlencoded':
        return send(handler, 415)
    try:
        length = int(handler.headers.get('Content-Length', '0'))
        if not 0 < length <= 4096:
            return send(handler, 400)
        form = parse_qs(handler.rfile.read(length).decode('utf-8'), strict_parsing=True)
        token = form.get('csrf', [''])[0]
        command = form.get('action', [''])[0]
        if not hmac.compare_digest(token, CSRF) or command not in ('pause', 'resume'):
            return send(handler, 403)
        set_pause(command == 'pause')
    except (ValueError, UnicodeError):
        return send(handler, 400)
    except OSError:
        return send(handler, 500)
    return send(handler, 303, location='/console')
