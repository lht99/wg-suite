"""Try this edition on a copy of the data: the Controller on a local port and the web page.

The sync process, the only one that writes to WireGuard, is not started.
"""
import json
import threading
import urllib.request

import host
import main

steps = []


def step(name, ok, text):
    steps.append({'name': name, 'ok': bool(ok), 'text': text})
    return ok


def controller(data):
    port = host.random_port()
    child = main.Child('thử', 'controller_server.py', main.environment(dict(data, port=port), WG_SYNC_BIND='127.0.0.1'))
    child.start()
    try:
        return main.wait_for(main.speaks, port, data['key'], data['network'])
    finally:
        child.stop()


def web():
    main.WEB.update(main.web_settings(), port=0, tls=None, fingerprint='', address='')
    server = main.Server(('127.0.0.1', 0), main.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open('http://127.0.0.1:%d/api/state' % server.server_address[1], timeout=10) as answer:
        return json.load(answer).get('step') == 'login'


def run():
    data = main.config()
    if not step('Cài đặt', data, 'Đọc được cài đặt của %s.' % data['interface'] if data else 'Không đọc được cài đặt trong bản sao.'):
        return
    live = main.live_peers(data)
    step('WireGuard', live is not None, 'Đọc được %d peer trên %s.' % (len(live), data['interface']) if live is not None
         else 'Không đọc được %s. Kiểm tra interface đang chạy.' % data['interface'])
    for name, test, good, bad in (
            ('Controller', lambda: controller(data), 'Khởi động được và nhận đúng khóa đăng ký hiện tại.', 'Controller bản mới không trả lời đúng. Xem log container.'),
            ('Trang web', web, 'Mở được, tài khoản cũ dùng tiếp.', 'Trang web bản mới không mở được.')):
        try:
            ok = test()
        except Exception as exc:
            ok, bad = False, '%s (%s)' % (bad, type(exc).__name__)
        step(name, ok, good if ok else bad)


run()
print(json.dumps(steps), flush=True)
