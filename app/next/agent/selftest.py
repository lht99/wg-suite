"""Try this edition on a copy of the data: the page, and a read-only sync of every interface."""
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
import json
import threading
import urllib.request

import nas_manager
import nas_pair
import store

steps = []


def step(name, ok, text):
    steps.append({'name': name, 'ok': bool(ok), 'text': text})


def web():
    server = ThreadingHTTPServer(('127.0.0.1', 0), nas_manager.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open('http://127.0.0.1:%d/api/interfaces' % server.server_address[1], timeout=10) as answer:
        return json.load(answer).get('step') == 'login'


def saved():
    """Settings of every interface; None when its installation was not finished."""
    result = []
    for item in store.manager()['instances']:
        store.STATE = store.ROOT / item['interface']
        result.append((item['interface'], store.setting('config') if store.path().is_file() else None))
    return result


def check(item):
    name, config = item
    if config is None:
        return [{'name': name, 'ok': True, 'text': 'Chưa cài xong, sẽ cài tiếp trên bản mới.'}]
    try:
        return [{'name': '%s: %s' % (name, s['name']), 'ok': s['ok'], 'text': s['detail']} for s in nas_pair.check_config(config)['steps']]
    except Exception as exc:
        return [{'name': name, 'ok': False, 'text': 'Không chạy được bước kiểm tra (%s).' % type(exc).__name__}]


try:
    items = saved()
    step('Cài đặt', items, 'Đọc được cài đặt của %d interface.' % len(items) if items else 'Bản sao không có interface nào.')
    step('Trang web', web(), 'Mở được, tài khoản cũ dùng tiếp.')
    with ThreadPoolExecutor(4) as pool:
        for found in pool.map(check, items):
            steps += found
except Exception as exc:
    step('Đọc bản sao', False, 'Không đọc được bản sao (%s).' % type(exc).__name__)
print(json.dumps(steps), flush=True)
