"""Move a running agent to another Controller, keeping the old one until all is checked."""
import hmac
import json
import threading

import nas_console
import suite
import nas_pair
import store


class Switch:
    def __init__(self, current_keys, apply, check=nas_pair.check_config, pairing=nas_pair.Pairing):
        self.current_keys, self.apply, self.check, self.make = current_keys, apply, check, pairing
        self.lock = threading.RLock()
        self.pairing, self.ready, self.note = None, None, {}

    def view(self):
        with self.lock:
            view = dict(self.pairing.view()) if self.pairing else {'state': 'idle'}
            view.update(self.note)
            previous = store.setting('previous')
            view['previous'] = '%s:%s' % (previous['controller'], previous['port']) if previous else None
            return view

    def request(self, form):
        host, port = nas_pair.address(form)
        with self.lock:
            self.cancel()
            pairing = self.make(host, port, store.setting('identity'), lambda key: self.prepare(host, port, key))
            pairing.start()
            self.pairing = pairing

    def cancel(self):
        with self.lock:
            if self.pairing:
                self.pairing.cancelled.set()
            self.pairing, self.ready, self.note = None, None, {}

    def prepare(self, host, port, key):
        config = store.setting('config')
        config.update(controller=host, port=port, registration=dict(config['registration'], key=key))
        self.examine(config)

    def examine(self, config):
        """Test first. Switch at once only when no managed peer would be removed."""
        result = self.check(config)
        if not result.get('desired') and result.get('desired') != {}:
            raise ValueError(result['steps'][-1]['detail'] if result.get('steps') else 'Thử kết nối không thành công')
        losing = sorted((store.load_managed_keys() & self.current_keys()) - result['desired'].keys())
        with self.lock:
            self.ready = (config, result['desired'])
            if losing and store.setting('mode') == 'active':
                known = {p['public_key']: p['wg_ip'] for p in store.snapshot()[0]}
                self.note = {'state': 'confirm', 'losing': [known.get(k, k[:12]) for k in losing]}
                return
        self.commit()

    def commit(self):
        with self.lock:
            if self.ready is None:
                raise ValueError('Chưa có Controller mới để chuyển.')
            config, desired = self.ready
            self.ready, self.note = None, {'state': 'switching'}
        self.apply(config, desired)

    def revert(self):
        previous = store.setting('previous')
        if previous is None:
            raise ValueError('Chưa có Controller cũ để quay lại.')
        with self.lock:
            self.cancel()
            self.note = {'state': 'checking'}
        def work():
            try:
                self.examine(previous)
            except Exception as exc:
                self.note = {'state': 'failed', 'message': 'Controller cũ: ' + (str(exc) or type(exc).__name__)[:200]}
        threading.Thread(target=work, daemon=True).start()


def respond(handler, code, data):
    body = json.dumps(data, ensure_ascii=False).encode()
    handler.send_response(code)
    for name, value in (('Content-Type', 'application/json; charset=utf-8'), ('Content-Length', str(len(body))),
                        ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff')):
        handler.send_header(name, value)
    handler.end_headers()
    handler.wfile.write(body)


def post(handler, expected, switch):
    if not hmac.compare_digest(handler.headers.get('Authorization', ''), expected):
        return respond(handler, 401, {'error': 'Hãy đăng nhập lại.'})
    if not hmac.compare_digest(handler.headers.get('X-CSRF-Token', '').encode(), nas_console.CSRF.encode()):
        return respond(handler, 403, {'error': 'Trang đã cũ. Hãy tải lại.'})
    size = handler.headers.get('Content-Length', '0')
    try:
        if not size.isdigit() or int(size) > 4096:
            raise ValueError('Dữ liệu không hợp lệ')
        try:
            form = json.loads(handler.rfile.read(int(size)))
        except ValueError:
            form = None
        if not isinstance(form, dict) or any(not isinstance(v, (str, int)) or isinstance(v, bool) for v in form.values()):
            raise ValueError('Dữ liệu không hợp lệ')
        action = {'request': lambda: switch.request(form), 'cancel': switch.cancel,
                  'commit': switch.commit, 'revert': switch.revert}.get(form.get('action'))
        if action is None:
            raise ValueError('Yêu cầu không hợp lệ')
        action()
        suite.tell('đổi Controller', ' · '.join(str(form[k])[:80] for k in ('action', 'controller', 'port') if form.get(k)))
        respond(handler, 200, switch.view())
    except (ValueError, AttributeError, KeyError) as exc:
        suite.tell('đổi Controller', '', exc)
        respond(handler, 400, {'error': str(exc)})


PANEL = '''<section class="panel"><div class="head"><h2>Đổi Controller</h2></div>
<form id="move"><label>IP hoặc tên miền mới <input id="newHost" required autocomplete="off"></label>
<label>Port <input id="newPort" value="9555" inputmode="numeric" size="6" required></label><button id="ask">Gửi yêu cầu phê duyệt</button></form>
<p id="moveText" role="status" style="margin-top:12px"></p><p id="moveCode" style="font-size:30px;letter-spacing:.08em" hidden></p>
<div class="tools" style="display:flex;gap:8px"><button id="commit" hidden>Vẫn chuyển</button><button id="stop" hidden>Hủy yêu cầu</button><button id="revert" hidden></button></div></section>
<style>#move input{font:inherit;background:#0e192a;color:#e4eaf4;border:1px solid #3a506c;border-radius:8px;padding:8px}</style><script>
(()=>{const $=id=>document.getElementById(id),token='__CSRF__';let state='idle';
const text={idle:()=>'Agent vẫn đồng bộ với Controller hiện tại cho tới khi Controller mới phê duyệt và thử kết nối thành công.',
pending:v=>`Đã gửi tới ${v.controller}:${v.port}. Mở web VPS mới, so mã dưới đây rồi phê duyệt. Mã khác nhau thì từ chối.`,
approved:()=>'Đã được phê duyệt. Đang thử kết nối…',checking:()=>'Đang thử kết nối…',switching:()=>'Đang chuyển Controller…',failed:v=>v.message,
confirm:v=>`Controller mới chưa cấp quyền cho ${v.losing.length} thiết bị đang dùng: ${v.losing.join(', ')}. Nếu chuyển, các thiết bị này sẽ bị gỡ khỏi máy Windows. Nên cấp quyền trên web VPS mới trước, rồi gửi lại yêu cầu.`};
function show(v){state=v.state;$('moveText').textContent=(text[state]||(()=>'Đang gửi…'))(v);$('moveCode').hidden=state!=='pending';$('moveCode').textContent=v.code||'';
$('commit').hidden=state!=='confirm';$('stop').hidden=!['pending','confirm'].includes(state);$('revert').hidden=!v.previous||!['idle','failed'].includes(state);
$('revert').textContent='Quay lại '+v.previous;$('ask').disabled=['approved','checking','switching'].includes(state)}
async function call(body){const r=await fetch('__WEB_BASE__/settings/controller',body?{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':token},body:JSON.stringify(body)}:{cache:'no-store'});
let d;try{d=await r.json()}catch{throw new Error(`Phản hồi không hợp lệ (${r.status})`)};if(!d||typeof d!=="object"||Array.isArray(d))throw new Error(`Phản hồi không hợp lệ (${r.status})`);if(!r.ok)throw new Error(d.error||"Lỗi "+r.status);show(d)}
const act=body=>{$('ask').disabled=true;call(body).catch(e=>{$('ask').disabled=false;$('moveText').textContent=e.message})};
$('move').onsubmit=e=>{e.preventDefault();$('moveText').textContent='Đang gửi…';act({action:'request',controller:$('newHost').value,port:$('newPort').value})};
$('commit').onclick=()=>confirm('Chuyển Controller và gỡ các thiết bị đã nêu?')&&act({action:'commit'});
$('stop').onclick=()=>act({action:'cancel'});$('revert').onclick=()=>act({action:'revert'});
call().catch(()=>{});setInterval(()=>{if(['idle','failed'].includes(state))return;call().catch(()=>{if(state==='switching'||state==='approved')setTimeout(()=>location.reload(),3000)})},2000)})()</script>'''


def panel():
    return PANEL.replace('__CSRF__', nas_console.CSRF)
