"""What the overview says about a newer version, and the button that installs it on Windows.

Windows takes the package from its Controller, in signed parts, when the administrator asks for it; win_update
then installs it. A máy Windows only shows the image to use.
"""
import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import zipfile

import latest
import store
from version import newer

try:
    import win_update as windows
except ImportError:
    windows = None

LIMIT = 32 * 1024 * 1024
STATUS, LOCK = {'state': '', 'text': ''}, threading.Lock()
_TRIED = set()  # Versions this process already attempted automatically, so a running agent tries each once.


def supported():
    """This machine can install updates from its Controller (Windows). A máy Windows updates by changing its image."""
    return windows is not None


def auto_enabled():
    """Auto-update is on unless the operator turned it off on this machine."""
    from pathlib import Path
    return not (Path(store.ROOT) / 'no-auto-update').exists()


def set_auto(on):
    from pathlib import Path
    flag = Path(store.ROOT) / 'no-auto-update'
    if on:
        flag.unlink(missing_ok=True)
    else:
        flag.touch(exist_ok=True)


def auto(agent, request, log):
    """Install a newer version from the Controller on its own: Windows only, when turned on, once per version, and
    never a version that already failed to come up here (service.py rolls a bad version back, so this cannot loop)."""
    if windows is None or not auto_enabled() or not newer(agent.CONTROLLER['version']):
        return
    target = str(agent.CONTROLLER['version'])
    with LOCK:
        if STATUS['state'] or target in _TRIED:
            return
        _TRIED.add(target)
    if windows.failure(store.ROOT, target):
        log('Bỏ qua tự cập nhật bản %s: lần trước không lên được, cần xem lại bằng tay.' % target)
        return
    try:
        start(agent, request, log)
        log('Tự cập nhật lên bản %s từ Controller.' % target)
    except ValueError:
        pass


class Failed(ValueError):
    pass


def view(controller):
    """The newer version, or None. 'button': this machine can install it from its Controller now."""
    if windows is None or not newer(controller):
        offered = latest.offer(controller)
        return offered and dict(offered, button=False)
    with LOCK:
        shown = dict(STATUS, version=str(controller), windows=True, vps_first=False, button=True)
    if not shown['state'] and not shown['text']:
        shown['text'] = windows.failure(store.ROOT, shown['version'])
    return shown


def part(agent, offset, request):
    session, key = agent.SESSION['id'], agent.SESSION['key']
    if not session or agent.SESSION['expires'] <= time.time() + 30:
        raise Failed('Chưa kết nối với Controller.')
    question = agent.signed_request({'cmd': 'agent_update_v1', 'gateway_ip': agent.cfg['wg_ip'], 'session_id': session, 'timestamp': int(time.time()),
                                     'nonce': secrets.token_hex(16), 'package': 'windows', 'offset': offset}, key)
    got = request(question, agent.cfg['controller'], agent.cfg['port'], 30)
    if got.get('status') != 'ok':
        raise Failed('Controller không gửi được gói cập nhật.')
    answer = {k: got.get(k) for k in ('version', 'size', 'sha256', 'offset', 'data')}
    text = json.dumps({'protocol': 'agent-update-v1', 'request_nonce': question['nonce'], 'response': answer}, sort_keys=True, separators=(',', ':'))
    if not hmac.compare_digest(str(got.get('mac')).encode(), hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest().encode()):
        raise Failed('Gói cập nhật không đúng chữ ký của Controller.')
    if type(answer['size']) is not int or not 0 < answer['size'] <= LIMIT or answer['offset'] != offset or not newer(answer['version']):
        raise Failed('Controller không có bản mới hơn.')
    return answer


def _collect(get_part):
    """(version, content), verified as a whole, from a part-getter get_part(offset) -> answer dict. The same
    verification for a gateway (session-signed parts) and a client-only machine (client-key-signed parts)."""
    content, first = b'', None
    while first is None or len(content) < first['size']:
        got = get_part(len(content))
        first = first or got
        data = base64.b64decode(got['data'])
        if not data or any(got[k] != first[k] for k in ('version', 'size', 'sha256')):
            raise Failed('Gói cập nhật thay đổi trong lúc tải. Hãy thử lại.')
        content += data
    if len(content) != first['size'] or hashlib.sha256(content).hexdigest() != first['sha256']:
        raise Failed('Gói cập nhật tải về bị lỗi. Hãy thử lại.')
    return first['version'], content


def fetch(agent, request):
    """(version, content) for a gateway agent, verified as a whole."""
    return _collect(lambda offset: part(agent, offset, request))


def _install(fetch_it, log):
    """Download with fetch_it() -> (version, content), stage it, and leave the swap to service.py on restart."""
    try:
        version, content = fetch_it()
        windows.stage(store.ROOT, version, content)
        result = 'installing', 'Đang cài bản %s. Trang sẽ mở lại sau khoảng một phút.' % version
        log('Đã tải bản %s từ Controller, đang cài' % version)
    except (OSError, ValueError, KeyError, TypeError, SyntaxError, zipfile.BadZipFile) as exc:
        result = '', str(exc) if isinstance(exc, ValueError) else 'Không lưu được gói cập nhật (%s).' % type(exc).__name__
        log('Cập nhật chưa thành công: ' + result[1])
    with LOCK:
        STATUS.update(state=result[0], text=result[1])


def work(agent, request, log):
    _install(lambda: fetch(agent, request), log)


def client_work(client, log):
    """Download the package from a client-only machine's own channel and stage it."""
    _install(lambda: _collect(client.update_part), log)


def start(agent, request, log):
    if windows is None:
        raise ValueError('Máy này cập nhật bằng cách đổi image.')
    if not newer(agent.CONTROLLER['version']):
        raise ValueError('Controller không có bản mới hơn.')
    with LOCK:
        if STATUS['state']:
            raise ValueError('Đang cập nhật.')
        STATUS.update(state='loading', text='Đang tải từ Controller…')
    threading.Thread(target=work, args=(agent, request, log), daemon=True).start()


def client_start(client, log):
    """Install a newer version on a client-only machine from its Controller. Like start() but the client fetches
    with its own key (client.update_part) instead of a gateway session, and compares against client.version (the
    Controller version it last saw)."""
    if windows is None:
        raise ValueError('Máy này cập nhật bằng cách đổi image.')
    if not newer(client.controller_version):
        raise ValueError('Controller không có bản mới hơn.')
    with LOCK:
        if STATUS['state']:
            raise ValueError('Đang cập nhật.')
        STATUS.update(state='loading', text='Đang tải từ Controller…')
    threading.Thread(target=client_work, args=(client, log), daemon=True).start()


def client_auto(client, log):
    """Auto-update a client-only machine, mirroring auto() for a gateway: Windows only, when turned on, once per
    version, and never a version that already failed to come up here (service.py rolls a bad version back, so this
    cannot loop)."""
    if windows is None or not auto_enabled() or not client.controller_version or not newer(client.controller_version):
        return
    target = str(client.controller_version)
    with LOCK:
        if STATUS['state'] or target in _TRIED:
            return
        _TRIED.add(target)
    if windows.failure(store.ROOT, target):
        log('Bỏ qua tự cập nhật bản %s: lần trước không lên được, cần xem lại bằng tay.' % target)
        return
    try:
        client_start(client, log)
        log('Tự cập nhật lên bản %s từ Controller.' % target)
    except ValueError:
        pass
