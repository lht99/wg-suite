"""Networks that the administrator of this machine sends to a peer by hand, without the Controller.

They are kept only here. Each one is added to what the Controller gave before the list is compared with WireGuard,
so nothing else has to know about them. A network set by hand stays where it is when the Controller gives the same one
to another peer; the Controller is told, together with what became of every one of them.
"""
import hmac
import ipaddress
import json
import subprocess
import time

import nas_console
import nas_routes
import store
import suite
import wg_tunnel

SETTING, MOST = 'manual_routes', 32
_STATE = {}  # network -> (state, address of the peer that the Controller wanted, words)
_GIVEN = {}  # public key -> networks from the Controller
_LEFT = {}  # (network, public key) -> until when a reading of WireGuard may still show it


def saved():
    return store.setting(SETTING) or []


def split(value):
    return [n for n in str(value or '').split(',') if n]


def beside(net, desired, key):
    """Words about a larger or smaller network that the Controller gave to another peer. The more exact one is used."""
    for other, peer in desired.items():
        for value in split(peer['allowed_ips']) if other != key else ():
            theirs = ipaddress.ip_network(value)
            if theirs != net and theirs.overlaps(net):
                return ('nằm trong dải %s của %s, địa chỉ trong dải nhỏ hơn đi theo route thủ công' if net.subnet_of(theirs) else
                        'riêng phần %s vẫn đi qua %s theo Controller') % (value, peer['wg_ip'])
    return ''


def merge(desired, current):
    """What WireGuard should have: the list of the Controller with the networks set here. `current` reads WireGuard."""
    routes = saved()
    _GIVEN.clear()
    _GIVEN.update({key: set(split(p['allowed_ips'])) for key, p in desired.items()})
    _STATE.clear()
    if not routes:
        return desired
    result = {key: dict(p) for key, p in desired.items()}
    owners = {net: key for key, nets in _GIVEN.items() for net in nets}
    foreign = {net for key, p in current().items() if key not in desired for net in split(p['allowed_ips'])}
    for route in routes:
        net, key = route['network'], route['key']
        holder = owners.get(net)
        if key not in desired:
            _STATE[net] = 'gone', '', ''
        elif holder == key:
            _STATE[net] = 'same', '', ''
        elif holder and net == desired[holder]['wg_ip'] + '/32':
            _STATE[net] = 'blocked', '', 'đây là địa chỉ của một máy trong VPN'
        elif net in foreign:
            _STATE[net] = 'blocked', '', 'dải đã thuộc một peer khác trên máy này mà agent không quản lý'
        else:
            if holder:
                result[holder]['allowed_ips'] = ','.join(n for n in split(result[holder]['allowed_ips']) if n != net)
            result[key]['allowed_ips'] += ',' + net
            _STATE[net] = 'other' if holder else 'on', desired[holder]['wg_ip'] if holder else '', beside(ipaddress.ip_network(net), desired, key)
    return result


def own():
    """{public key: networks} that are not from the Controller. It gets them in a report of their own."""
    now = time.monotonic()
    for item in [i for i, until in _LEFT.items() if until < now]:
        del _LEFT[item]
    mine = {}
    for net, key in {(r['network'], r['key']) for r in saved()} | set(_LEFT):
        mine.setdefault(key, set()).add(net)
    if not mine:
        return mine
    if not _GIVEN:  # Before the first list after a start: the one that was kept.
        _GIVEN.update({p['public_key']: set(split(p['allowed_ips'])) for p in store.snapshot()[0]})
    return {key: nets - _GIVEN.get(key, set()) for key, nets in mine.items()}


def view(interface, desired, current):
    """Every network with what became of it."""
    rows, refused = [], nas_routes.refusals(interface)
    for route in saved():
        net, key = route['network'], route['key']
        state, wanted, detail = _STATE.get(net, ('waiting', '', ''))
        if state in ('on', 'same', 'other'):
            if net in refused:
                state, detail = 'other' if state == 'other' else 'blocked', refused[net]
            elif net not in split(current.get(key, {}).get('allowed_ips')):
                state = 'other' if state == 'other' else 'waiting'
        rows.append({'network': net, 'peer': (desired or {}).get(key, {}).get('wg_ip') or route['wg_ip'], 'state': state, 'wanted': wanted, 'detail': detail[:300]})
    return rows


def parse(text):
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        raise ValueError('“%s” không phải IP hoặc dải mạng. Ví dụ 11.11.11.11 hoặc 11.11.11.0/24.' % str(text).strip()[:60]) from None
    if net.version != 4:
        raise ValueError('Chỉ hỗ trợ IPv4.')
    return net


def add(agent, form):
    """Checks everything that can be known now. Returns a line for the journal."""
    net, key, desired = parse(form.get('network', '')), form.get('key'), agent._GIVEN
    if desired is None:
        raise ValueError('Agent chưa nhận danh sách máy từ Controller. Đợi đồng bộ xong rồi thử lại.')
    if key not in desired:
        raise ValueError('Hãy chọn máy mà dải này đi qua.')
    routes, peer = saved(), desired[key]
    if any(r['network'] == str(net) for r in routes):
        raise ValueError('Dải %s đã có trong danh sách. Xóa dòng cũ trước nếu muốn đổi máy.' % net)
    if len(routes) >= MOST:
        raise ValueError('Tối đa %d route thủ công.' % MOST)
    if net.overlaps(agent.MANAGED_NETWORK):
        raise ValueError('Dải %s trùng với mạng VPN %s. Các máy trong VPN đã có đường đi sẵn.' % (net, agent.MANAGED_NETWORK))
    current = agent.dump(agent.cfg['interface'])
    trial = {key: dict(peer, allowed_ips=str(net))}
    bad = nas_routes.choose(agent.cfg['interface'], trial, {**current, key: dict(current.get(key, {}), allowed_ips=str(net))}, agent.MANAGED_NETWORK, wg_tunnel.networks_in_use())[1]
    if bad:
        raise ValueError('Không dùng được dải %s: %s.' % (net, bad[str(net)]))
    if any(str(net) in split(p['allowed_ips']) for k, p in current.items() if k not in desired):
        raise ValueError('Dải %s đã thuộc một peer khác trên máy này mà agent không quản lý.' % net)
    store.put(SETTING, routes + [{'network': str(net), 'key': key, 'wg_ip': peer['wg_ip']}])
    return 'Đã làm: thêm route thủ công %s qua %s' % (net, peer['wg_ip'])


def remove(agent, form):
    route = next((r for r in saved() if r['network'] == form.get('network')), None)
    if route is None:
        raise ValueError('Route này không còn trong danh sách. Hãy tải lại trang.')
    _LEFT[route['network'], route['key']] = time.monotonic() + 10
    store.put(SETTING, [r for r in saved() if r != route])
    return 'Đã làm: xóa route thủ công %s qua %s' % (route['network'], route['wg_ip'])


def use(agent, record):
    """At once, and also while the Controller does not answer: only the networks of peers that WireGuard has."""
    if agent._GIVEN is None:
        return
    name = agent.cfg['interface']
    current = agent.dump(name)
    desired = merge(agent._GIVEN, lambda: current)
    changed = []
    for key, peer in desired.items():
        found = agent.compare_peer(current[key], peer, refresh_stale_endpoints=False).get('allowed_ips') if key in current else None
        if found:
            changed.append(dict(peer, changes={'allowed_ips': found}))
    if changed:
        # A network moves from one peer to another: the one that gives it up goes first.
        changed.sort(key=lambda p: len(split(p['changes']['allowed_ips']['new'])) > len(split(p['changes']['allowed_ips']['old'])))
        agent.apply(name, {'update': changed})
        current = agent.dump(name)
    agent._LAST_DESIRED = desired
    nas_routes.tick(name, desired, current, agent.MANAGED_NETWORK, record)
    agent.REPORT.set()


def listing(agent, names, paused):
    """For the page."""
    given = agent._GIVEN or {}
    try:
        rows = view(agent.cfg['interface'], given, agent.recent(agent.cfg['interface'], agent.dump))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        rows = [dict(r, state='waiting') for r in view(agent.cfg['interface'], given, {})]
    called = {p['wg_ip']: names.get(key) or p.get('name') or '' for key, p in given.items()}
    title = lambda ip: '%s · %s' % (called[ip], ip) if called.get(ip) else ip
    return {'paused': paused, 'routes': [dict(r, title=title(r['peer']), wanted=title(r['wanted']) if r['wanted'] else '') for r in rows],
            'peers': [{'key': key, 'title': title(p['wg_ip'])} for key, p in sorted(given.items(), key=lambda i: ipaddress.ip_address(i[1]['wg_ip']))]}


def respond(handler, code, data):
    body = json.dumps(data, ensure_ascii=False).encode()
    handler.send_response(code)
    for name, value in (('Content-Type', 'application/json; charset=utf-8'), ('Content-Length', str(len(body))), ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff')):
        handler.send_header(name, value)
    handler.end_headers()
    handler.wfile.write(body)


def post(handler, expected, agent, names, record, lock, paused, active):
    if not hmac.compare_digest(handler.headers.get('Authorization', ''), expected):
        return respond(handler, 401, {'error': 'Hãy đăng nhập lại.'})
    if not hmac.compare_digest(handler.headers.get('X-CSRF-Token', '').encode(), nas_console.CSRF.encode()):
        return respond(handler, 403, {'error': 'Trang đã cũ. Hãy tải lại.'})
    size, form = handler.headers.get('Content-Length', '0'), None
    try:
        if size.isdigit() and int(size) <= 4096:
            try:
                form = json.loads(handler.rfile.read(int(size)))
            except ValueError:
                pass
        if not isinstance(form, dict) or not all(isinstance(v, str) for v in form.values()) or form.get('action') not in ('add', 'remove'):
            raise ValueError('Yêu cầu không hợp lệ.')
        if not active:
            raise ValueError('Agent đang ở chế độ chỉ theo dõi nên không đặt route được.')
        with lock:
            line = (add if form['action'] == 'add' else remove)(agent, form)
            record(line)
            if not paused():
                use(agent, record)
        respond(handler, 200, listing(agent, names(), paused()))
    except (ValueError, KeyError) as exc:
        suite.tell('route thủ công', str((form or {}).get('network', ''))[:60] if isinstance(form, dict) else '', exc)
        respond(handler, 400, {'error': str(exc)})
    except (OSError, subprocess.SubprocessError) as exc:
        suite.tell('route thủ công', '', exc)
        respond(handler, 500, {'error': 'Không đọc được WireGuard hoặc bảng route của máy này (%s). Agent sẽ thử lại ở lần đồng bộ sau.' % type(exc).__name__})


PANEL = '''<section class="panel"><div class="head"><h2>Route thủ công</h2></div>
<p>Cho một IP hoặc dải mạng đi qua một máy trong VPN, không cần chờ Controller. Chỉ lưu trên máy này.</p>
<form id="mrForm"><label>IP hoặc dải mạng <input id="mrNet" required autocomplete="off" spellcheck="false" placeholder="11.11.11.11 hoặc 11.11.11.0/24"></label>
<label>Đi qua <select id="mrPeer" required></select></label><button id="mrAdd">Thêm</button></form>
<p id="mrText" role="status"></p><div id="mrList"></div>
<small>Máy được chọn phải tới được dải đó, ví dụ dải nằm trong mạng LAN của nó. Nếu Controller giao cùng dải cho máy khác, route thủ công vẫn được giữ và Controller được báo.</small></section>
<style>#mrForm{display:flex;flex-wrap:wrap;gap:10px;align-items:end;margin:12px 0}#mrForm input,#mrForm select{font:inherit;background:#0e192a;color:#e4eaf4;border:1px solid #3a506c;border-radius:8px;padding:8px;max-width:100%}
#mrList .mr{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;justify-content:space-between;padding:10px 0;border-top:1px solid #304057}#mrList .mr>div{min-width:0;flex:1 1 220px;overflow-wrap:anywhere}#mrList small{display:block}
#mrList .ok{color:#8dd9b5}#mrList .warn{color:#ffd18c}#mrList .bad,#mrText.bad{color:#ff9c9c}#mrText:empty{display:none}</style><script>
(()=>{const $=id=>document.getElementById(id),el=(t,x,c)=>{const e=document.createElement(t);if(x)e.textContent=x;if(c)e.className=c;return e};let shown='',busy=false;
const words=r=>({on:['ok','Đang dùng'+(r.detail?' · '+r.detail:'')],same:['ok','Đang dùng · Controller cũng giao dải này cho máy này'],
other:[r.detail?'bad':'warn',(r.detail?'Chưa dùng được: '+r.detail+' · ':'Đang dùng · ')+'Controller giao dải này cho '+r.wanted+', agent giữ route thủ công'],
blocked:['bad','Chưa dùng được: '+r.detail],gone:['bad','Máy này không còn trong danh sách của Controller'],waiting:['warn','Chờ áp dụng']})[r.state];
function say(t,bad){$('mrText').textContent=t;$('mrText').className=bad?'bad':''}
function show(d){const text=JSON.stringify(d);if(text===shown)return;shown=text;const pick=$('mrPeer'),was=pick.value;
pick.replaceChildren(...d.peers.map(p=>{const o=el('option',p.title);o.value=p.key;return o}));if(d.peers.some(p=>p.key===was))pick.value=was;$('mrAdd').disabled=!d.peers.length;
$('mrList').replaceChildren(...(d.paused?[el('p','Đồng bộ đang tạm dừng, thay đổi được áp dụng khi tiếp tục.','warn')]:[]),...d.routes.map(r=>{const row=el('div','','mr'),info=el('div'),off=el('button','Xóa'),[c,t]=words(r);
info.append(el('b',r.network+' → '+r.title),el('small',t,c));off.type='button';off.setAttribute('aria-label','Xóa route '+r.network);off.onclick=()=>confirm('Xóa route '+r.network+'?')&&act({action:'remove',network:r.network},'Đã xóa '+r.network+'.',off);row.append(info,off);return row}),
...(d.routes.length?[]:[el('p',d.peers.length?'Chưa có route thủ công nào.':'Chưa nhận danh sách máy từ Controller.','empty')]))}
async function call(body){const r=await fetch('__WEB_BASE__/settings/routes',body?{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':'__CSRF__'},body:JSON.stringify(body)}:{cache:'no-store'});let d;try{d=await r.json()}catch{throw new Error(`Phản hồi không hợp lệ (${r.status})`)};if(!d||typeof d!=='object'||Array.isArray(d))throw new Error(`Phản hồi không hợp lệ (${r.status})`);if(!r.ok)throw new Error(d.error||'Lỗi '+r.status);show(d);return d}
async function act(body,done,button){if(busy)return;busy=true;button.disabled=true;say('Đang áp dụng…');try{await call(body);say(done);return true}catch(e){say(e.message,true)}finally{busy=false;button.disabled=false}}
$('mrForm').onsubmit=async e=>{e.preventDefault();if(await act({action:'add',network:$('mrNet').value,key:$('mrPeer').value},'Đã thêm. Xem trạng thái ở dòng bên dưới.',$('mrAdd')))$('mrNet').value=''};
call().catch(()=>{});setInterval(()=>{if(!document.hidden&&!busy&&document.activeElement!==$('mrPeer'))call().catch(()=>{})},4000)})()</script>'''


def panel():
    return PANEL.replace('__CSRF__', nas_console.CSRF)
