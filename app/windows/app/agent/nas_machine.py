"""The settings of this computer inside the settings of an interface.

They belong to the program of the main page, which owns the account. Questions of this page are handed on to it with the
cookie of the visitor, so that it decides itself who may do what.
"""
import hmac
import http.client
import json
import os
from urllib.parse import quote

import nas_console

ASKED, CHANGED = ('settings',), ('two-factor', 'password', 'rdp', 'tune')


def panel():
    return ('<section class="panel"><div class="head"><h2>Cài đặt chung</h2></div><div id="machine"></div>'
            '<small>Remote Desktop, đăng nhập hai lớp và mật khẩu dùng chung cho mọi interface trên máy này.</small></section><script src="__WEB_BASE__/settings.js"></script><script>'
            '(()=>{const call=async(path,body)=>{const r=await fetch("__WEB_BASE__/settings/machine/"+path,body?{method:"POST",headers:{"Content-Type":"application/json","X-CSRF-Token":"' + nas_console.CSRF + '"},body:JSON.stringify(body)}:{cache:"no-store"});'
            'let d;try{d=await r.json()}catch{throw Object.assign(new Error(`Phản hồi không hợp lệ (${r.status})`),{away:r.status===502})};if(!d||typeof d!=="object"||Array.isArray(d))throw new Error(`Phản hồi không hợp lệ (${r.status})`);if(!r.ok)throw Object.assign(new Error(d.error||"Lỗi "+r.status),{away:r.status===502});return d};machineSettings(document.getElementById("machine"),call)().catch(e=>{document.getElementById("machine").textContent=e.message})})()</script>')


def answer(handler, status, body, cookies=()):
    handler.send_response(status)
    for name, value in (('Content-Type', 'application/json; charset=utf-8'), ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff'), ('Content-Length', str(len(body))), *(('Set-Cookie', c) for c in cookies)):
        handler.send_header(name, value)
    handler.end_headers()
    handler.wfile.write(body)


def handle(handler, expected, interface):
    if not hmac.compare_digest(handler.headers.get('Authorization', ''), expected):
        return answer(handler, 401, '{"error":"Hãy đăng nhập lại."}'.encode())
    name, change, body = handler.path[len('/settings/machine/'):], handler.command == 'POST', None
    if name not in (CHANGED if change else ASKED):
        return answer(handler, 404, '{"error":"Không tìm thấy"}'.encode())
    if change:
        if not hmac.compare_digest(handler.headers.get('X-CSRF-Token', '').encode(), nas_console.CSRF.encode()):
            return answer(handler, 403, '{"error":"Trang đã cũ. Hãy tải lại."}'.encode())
        size = handler.headers.get('Content-Length', '0')
        if not size.isdigit() or int(size) > 4096:
            return answer(handler, 413, '{"error":"Dữ liệu quá lớn"}'.encode())
        body = handler.rfile.read(int(size))
        if name == 'tune':  # Only the interface of this page.
            try:
                body = json.dumps(dict(json.loads(body), interface=interface)).encode()
            except (ValueError, TypeError):
                return answer(handler, 400, '{"error":"Dữ liệu không hợp lệ"}'.encode())
    host = os.environ.get('NAS_MANAGER_BIND', '127.0.0.1')
    main = http.client.HTTPConnection('127.0.0.1' if host == '0.0.0.0' else host, int(os.environ.get('NAS_MANAGER_PORT') or 0), timeout=45)
    try:
        main.request(handler.command, '/agent/api/' + name + ('' if change else '?interface=' + quote(interface)), body, {'Cookie': handler.headers.get('Cookie', ''), 'X-Setup': '1', 'Content-Type': 'application/json'})
        reply = main.getresponse()
        answer(handler, reply.status, reply.read(), reply.headers.get_all('Set-Cookie') or ())
    except (OSError, http.client.HTTPException):
        answer(handler, 502, '{"error":"Trang chính của agent chưa trả lời. Thử lại sau vài giây."}'.encode())
    finally:
        main.close()
