"""A newer version offered by the Controller: fetched in signed parts when the administrator asks for it.

Windows installs it at once (win_update). A máy Windows either runs it from its state folder (program), or only
prepares the files and shows the build command.
"""
import base64
import hashlib
import hmac
import json
import secrets
import tarfile
import threading
import time
import zipfile

import release
import store

try:
    import win_update as windows
except ImportError:
    windows = None
    import program

LIMIT = 32 * 1024 * 1024
STATUS, LOCK = {'state': '', 'text': ''}, threading.Lock()


class Failed(ValueError):
    pass


def view(offered):
    """What the overview shows, or None when the Controller has nothing newer."""
    if not release.newer(offered):
        return None
    with LOCK:
        shown = dict(STATUS, version=offered, windows=windows is not None, ready=None)
    if windows is None:
        ready = release.prepared(store.ROOT)
        shown['ready'] = ready if ready and ready['version'] == offered else None
        shown['needs_image'] = program.possible()
        if not shown['state'] and not shown['text']:
            shown['text'] = program.failure(offered)
    elif not shown['state']:
        shown['text'] = windows.failure(store.ROOT, offered)
    return shown


def fetched():
    """{'image': version} while a version from the Controller runs instead of the one in the image."""
    return None if windows else program.view()


def part(agent, kind, offset, request):
    session, key = agent.SESSION['id'], agent.SESSION['key']
    if not session or agent.SESSION['expires'] <= time.time() + 30:
        raise Failed('Chưa kết nối với Controller.')
    question = agent.signed_request({'cmd': 'agent_update_v1', 'gateway_ip': agent.cfg['wg_ip'], 'session_id': session, 'timestamp': int(time.time()),
                                     'nonce': secrets.token_hex(16), 'package': kind, 'offset': offset}, key)
    got = request(question, agent.cfg['controller'], agent.cfg['port'], 30)
    if got.get('status') != 'ok':
        raise Failed('Controller không gửi được gói cập nhật.')
    answer = {k: got.get(k) for k in ('version', 'size', 'sha256', 'offset', 'data')}
    text = json.dumps({'protocol': 'agent-update-v1', 'request_nonce': question['nonce'], 'response': answer}, sort_keys=True, separators=(',', ':'))
    if not hmac.compare_digest(str(got.get('mac')).encode(), hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest().encode()):
        raise Failed('Gói cập nhật không đúng chữ ký của Controller.')
    if type(answer['size']) is not int or not 0 < answer['size'] <= LIMIT or answer['offset'] != offset or not release.newer(answer['version']):
        raise Failed('Controller không có bản mới hơn.')
    return answer


def fetch(agent, kind, request):
    """(version, content), verified as a whole."""
    content, first = b'', None
    while first is None or len(content) < first['size']:
        got = part(agent, kind, len(content), request)
        first = first or got
        data = base64.b64decode(got['data'])
        if not data or any(got[k] != first[k] for k in ('version', 'size', 'sha256')):
            raise Failed('Gói cập nhật thay đổi trong lúc tải. Hãy thử lại.')
        content += data
    if len(content) != first['size'] or hashlib.sha256(content).hexdigest() != first['sha256']:
        raise Failed('Gói cập nhật tải về bị lỗi. Hãy thử lại.')
    return first['version'], content


def work(agent, request, log, run=False):
    try:
        version, content = fetch(agent, 'windows' if windows else 'suite', request)
        if windows:
            windows.stage(store.ROOT, version, content)
            result = 'installing', 'Đang cài bản %s. Trang sẽ mở lại sau khoảng một phút.' % version
        elif run:
            program.stage(version, content)
            result = 'installing', 'Đang chuyển sang bản %s. Trang sẽ mở lại sau khoảng một phút.' % version
        else:
            release.keep(store.ROOT, version, content)
            result = '', ''
        log('Đã tải bản %s từ Controller' % version + (', đang khởi động lại để chạy' if run else ''))
    except (OSError, ValueError, KeyError, TypeError, SyntaxError, zipfile.BadZipFile, tarfile.TarError) as exc:
        result = '', str(exc) if isinstance(exc, ValueError) else 'Không lưu được gói cập nhật (%s).' % type(exc).__name__
        log('Cập nhật chưa thành công: ' + result[1])
    with LOCK:
        STATUS.update(state=result[0], text=result[1])
    if run and result[0]:
        time.sleep(2)  # The page shows the message first.
        program.restart()


def to_image():
    if windows or not program.view():
        raise ValueError('Máy này đang chạy bản trong image.')
    program.to_image()


def start(agent, request, log, run=False):
    if not release.newer(agent.CONTROLLER['version']):
        raise ValueError('Controller không có bản mới hơn.')
    with LOCK:
        if STATUS['state']:
            raise ValueError('Đang cập nhật.')
        STATUS.update(state='loading', text='Đang tải từ Controller…')
    threading.Thread(target=work, args=(agent, request, log, run and windows is None), daemon=True).start()
