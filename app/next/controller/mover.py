"""Move this Controller to another VPS.

The old VPS shows a code with its address and one secret for this move; a backup file holds the same. The new VPS reads
it, asks the old one, and shows the same code. After the approval it fetches the data as it is now, starts
the interface with the same key, and says so. The old VPS calls it back all the time and returns what it found, so
the new one can show which port is closed. Only after such a call worked, the old VPS tells the agents where to go. The old
VPS runs until its administrator ends it, so nobody is cut off while something is still wrong. After that its interface
is off, but it still answers the new VPS and the machines that ask about the move.

move.json belongs to the web page of either side, move-seen.json to its sync server.
"""
import base64
from contextlib import closing
import errno
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time

import connection_code
from modules.gateway_db import db, db_readonly
import settings
from settings import Invalid
import wg_tunnel
from wgenv import DB, STATE

MINE, SEEN = STATE / 'move.json', STATE / 'move-seen.json'
PREFIX = 'WGM1.'
VALID, FRESH, PART = 7 * 86400, 30, 192 * 1024
HOST = r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?'
CLOSED = 'không có trả lời. Port chưa mở ở bảng điều khiển của nhà cung cấp VPS, hoặc tường lửa trên VPS mới đang chặn.'
_NONCES, _LOCK = {}, threading.Lock()
_CHECKED = {}  # Of the server process: the last look at the new VPS, and whether one is going on.
_REPORTS = {}  # Of the server process: what machines said that could not go over.
_BACKUP = {}  # Of the server process: the data of the moment of the approval.


# --- Journal

def note(text, target='-'):
    """One step of a move: in the log of the container, and in the journal on the web page once there is a database."""
    print('Chuyển VPS: ' + text, flush=True)
    if not DB.is_file():
        return
    try:
        from admin_api import Store
        with closing(db()) as con, con:
            Store.audit(con, 'vps_move', target, {}, {'text': text})
    except sqlite3.Error as exc:  # The move itself is more important.
        print('Không ghi được nhật ký: %s' % type(exc).__name__, flush=True)


def journal():
    try:
        with closing(db_readonly()) as con:
            rows = con.execute("SELECT ts,after_json FROM admin_api_audit WHERE operation='vps_move' ORDER BY id DESC LIMIT 40").fetchall()
        return [{'time': at, 'text': json.loads(detail)['text']} for at, detail in rows]
    except (sqlite3.Error, ValueError, KeyError):
        return []


def called(ip):
    """The machine as the user knows it."""
    try:
        with closing(db_readonly()) as con:
            row = con.execute('SELECT label FROM admin_api_labels WHERE wg_ip=?', (ip,)).fetchone()
    except sqlite3.Error:
        row = None
    return '%s (%s)' % (row[0], ip) if row and row[0] else ip


def where(wanted):
    return '%s, TCP %d, UDP %d' % (wanted['host'], wanted['port'], wanted['udp'])


# --- Files and signatures

def read(path):
    """{} without a move. A file that another program holds just now is not that: whoever took it for the end stopped the move."""
    try:
        data = json.loads(settings.read_text(path))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write(path, data):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.move')  # Mode 0600: it holds the secret.
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as file:
            json.dump(data, file)
        settings.put_in_place(name, path)
    except BaseException:
        os.unlink(name)
        raise


def sign(key, kind, data):
    text = json.dumps([kind, data], sort_keys=True, separators=(',', ':'))
    return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()


def code(key, wanted):
    """Shown on both sides; it covers the new address, so nobody can change that on the way."""
    return '%08d' % (int(sign(key, 'code', wanted)[:12], 16) % 10 ** 8)


def place(host, port, udp):
    """The checked new address."""
    host = str(host or '').strip()
    if not re.fullmatch(HOST, host):
        raise Invalid('Địa chỉ VPS mới phải là IP hoặc tên miền.')
    result = {'host': host}
    for name, value in (('port', port), ('udp', udp)):
        value = str(value or '').strip()
        if not value.isascii() or not value.isdigit() or not 1 <= int(value) <= 65535:
            raise Invalid('Port phải là số từ 1 đến 65535.')
        result[name] = int(value)
    return result


# --- Old VPS, web page

def role(name):
    data = read(MINE)
    return data if data.get('role') == name else {}


def frozen():
    """Changes made here after the approval would be lost, because the new VPS already has the data."""
    return role('old').get('stage') in ('approved', 'finished')


def finished():
    return role('old').get('stage') == 'finished'


def interface_text(data):
    """The interface as a file, also when WGDashboard or somebody else made it. ('', 0) when it is ours already."""
    name = data['interface']
    shared = [l for l in wg_tunnel.run('wg', 'show', name, 'preshared-keys').splitlines() if not l.endswith('(none)')]
    if name in wg_tunnel.saved(STATE):
        return '', len(shared)
    private = wg_tunnel.run('wg', 'show', name, 'private-key').strip()
    port = int(wg_tunnel.run('wg', 'show', name, 'listen-port').strip())
    prefix = ipaddress.ip_network(data['network']).prefixlen
    if not wg_tunnel.valid_key(private):
        raise Invalid('Không đọc được khóa của %s.' % name)
    return wg_tunnel.text('%s/%d' % (data['address'], prefix), private, port, (), True), len(shared)


def everything(data, password, about):
    """A backup with the interface and every peer that is on it now, and how many peers use a preshared key."""
    import host
    text, shared = interface_text(data)
    with closing(db_readonly()) as con:
        gateways = {r[0] for r in con.execute("SELECT public_key FROM gateways WHERE role IN ('gateway','dual')")}
    now = int(time.time())
    peers = host.peer_ips(data['interface'], ipaddress.ip_network(data['network']))[0]
    adopt = [(ip, key, 'agent' if key in gateways else 'client', now) for ip, key in peers.items()]
    import old_state
    return old_state.backup(STATE, data, password, dict(about, elsewhere=bool(text)), text, adopt)[0], shared


def invitation(data):
    """(the offer that is open now or a new one, what the new VPS has to know). Earlier codes and files stay valid."""
    now, before, key = int(time.time()), role('old'), public_key(data)
    if not before or before['expires'] < now or before['public_key'] != key:
        before = {'role': 'old', 'id': secrets.token_hex(8), 'key': secrets.token_urlsafe(32), 'stage': 'offered', 'public_key': key}
    return dict(before, expires=now + VALID), {'id': before['id'], 'key': before['key'], 'host': data['public_host'], 'port': data['port'], 'udp': current_udp(data), 'public_key': key}


def make_code(data):
    """One line to paste on the new VPS, instead of a file. It gives nothing away before the approval."""
    if frozen():
        raise Invalid('VPS này đã đồng ý một lần chuyển. Xóa trạng thái chuyển hoặc làm lại từ bước kiểm tra trước.')
    try:
        offered, move = invitation(data)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise Invalid('Không đọc được interface %s nên chưa chuyển được. Kiểm tra nó còn chạy.' % data['interface']) from None
    write(MINE, offered)
    return {'code': PREFIX + connection_code.encode(move['host'], move['port'], move['id'] + '.' + move['key'])[len(connection_code.PREFIX):], 'expires': offered['expires']}


def read_code(text):
    """(the offer, the settings of the old VPS, the address it sees)"""
    text = ''.join(str(text or '').split())
    if text.startswith(connection_code.PREFIX):
        raise Invalid('Đây là mã kết nối dành cho NAS. Hãy lấy mã chuyển ở VPS cũ: Cài đặt → Sao lưu và chuyển VPS.')
    try:
        if not text.startswith(PREFIX):
            raise ValueError
        host, port, secret = connection_code.decode(connection_code.PREFIX + text[len(PREFIX):])
        identifier, _, key = secret.partition('.')
        if not re.fullmatch(HOST, host) or not 1 <= port <= 65535 or not re.fullmatch('[0-9a-f]{16}', identifier) or len(key) < 32:
            raise ValueError
    except (ValueError, TypeError):
        raise Invalid('Mã chuyển không đúng hoặc bị thiếu ký tự. Hãy sao chép lại cả dòng.') from None
    offered = {'id': identifier, 'key': key, 'host': host, 'port': port}
    try:
        answer = ask(offered, 'hello', patience=5)
    except OSError:
        raise Invalid('Chưa gọi được VPS cũ tại %s, TCP %d. Kiểm tra nó còn chạy và port này còn mở. Nếu VPS cũ đã hỏng, hãy nhập từ file sao lưu.' % (host, port)) from None
    if answer.get('state') != 'waiting' or not isinstance(answer.get('settings'), dict):
        raise Invalid('VPS cũ không nhận mã này: mã đã quá 7 ngày, đã bị xóa, hoặc lần chuyển đó đã được đồng ý. Hãy tạo mã mới ở đó.')
    old = answer['settings']
    offered['udp'] = old.get('udp', 0)
    return offered, old, public(answer.get('you'))


def public(address):
    try:
        return address if ipaddress.ip_address(address).is_global else ''
    except ValueError:
        return ''


def export(data, password):
    """(file, preshared keys, whether the interface key is in it, whether it is marked for a move). One file for both uses: it restores this Controller
    anywhere, and for some days it can also ask this VPS for a move. A backup made while a move is going on leaves
    that move alone, and earlier files stay valid beside the new one."""
    import old_state
    if not 10 <= len(password) <= 200:
        raise Invalid('Mật khẩu của file phải có ít nhất 10 ký tự.')
    offered, about = {}, {}
    try:
        if not frozen():
            offered, move = invitation(data)
            about = {'move': move}
        content, shared = everything(data, password, about)
    except (OSError, ValueError, subprocess.SubprocessError):  # The interface is down: a backup is still possible.
        content, whole = old_state.backup(STATE, data, password)
        return content, 0, whole, False
    if about:
        write(MINE, offered)
    return content, shared, True, bool(about)


def public_key(data):
    return wg_tunnel.run('wg', 'show', data['interface'], 'public-key').strip()


def current_udp(data):
    return int(wg_tunnel.run('wg', 'show', data['interface'], 'listen-port').strip() or 0)


def old_view(gateways=()):
    """What the page of the old VPS shows, or None without a move."""
    data, seen = role('old'), read(SEEN)
    if not data or data['stage'] == 'offered' and data['expires'] < time.time():
        return None
    seen = seen if seen.get('id') == data['id'] else {}
    wanted = data.get('wanted') or seen.get('wanted')
    arrived = seen.get('arrived', [])
    return {'role': 'old', 'expires': data['expires'], 'stage': 'asked' if data['stage'] == 'offered' and wanted else data['stage'], 'wanted': wanted, 'code': code(data['key'], wanted) if wanted else '',
            'running': bool(seen.get('running')), 'failed': seen.get('failed', ''), 'confirmed': bool(seen.get('confirmed')), 'checked': seen.get('checked'), 'heard': int(time.time()) - seen['at'] if seen.get('at') else None,
            'machines': [dict(g, arrived=g['wg_ip'] in arrived, report=seen.get('reports', {}).get(g['wg_ip'], '')) for g in data.get('machines') or gateways], 'finished': data.get('finished')}


def asked():
    view = old_view()
    return bool(view and view['stage'] == 'asked')


def probe(wanted, key, identifier, kind, wait=4):
    """'' when the new VPS answers on this port, else why not. It listens there while it waits."""
    tcp, proof = kind == 'tcp', secrets.token_hex(16)
    port, reason = wanted['port' if tcp else 'udp'], CLOSED
    question = json.dumps({'id': identifier, 'nonce': proof, 'mac': sign(key, 'probe', proof)}).encode() + b'\n'
    for _ in range(1 if tcp else 3):  # A datagram may be lost.
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as link:
                link.settimeout(wait if tcp else wait / 3)
                link.connect((wanted['host'], port))
                link.sendall(question)
                if hmac.compare_digest(link.recv(64), sign(key, 'here', proof).encode()):
                    return ''
                reason = 'có chương trình khác trả lời, không phải VPS mới. Kiểm tra lại địa chỉ và port.'
        except (ConnectionRefusedError, ConnectionResetError):
            reason = 'tới được máy đó nhưng bị từ chối: tường lửa trên máy chặn, hoặc trang cài của VPS mới không còn mở.'
        except OSError as exc:
            reason = 'tường lửa ngay trên VPS mới từ chối (iptables, ufw).' if exc.errno in (errno.EHOSTUNREACH, errno.EACCES) else CLOSED
    return reason


def serves(address, port, wait=4):
    """'' when the Controller of the new VPS answers, after the move files are done with."""
    try:
        with socket.create_connection((address, port), wait) as link:
            link.sendall(b'{}\n')
            return '' if b'"status"' in link.recv(200) else 'có chương trình khác trả lời, không phải Controller.'
    except ConnectionRefusedError:
        return 'bị từ chối: tường lửa trên VPS mới chặn, hoặc Controller ở đó không chạy.'
    except OSError:
        return CLOSED


def waiting_request():
    """(move, what the new VPS said) of a request that can be approved now."""
    data, seen = role('old'), read(SEEN)
    if not data or data['stage'] != 'offered' or data['expires'] < time.time() or seen.get('id') != data['id'] or not seen.get('wanted'):
        raise Invalid('Không có yêu cầu chuyển nào đang chờ.')
    return data, seen


def check(wait=4):
    """Everything that can be known before the approval, or why machines do not come over after it. Changes nothing."""
    data, seen = role('old'), read(SEEN)
    runs = data.get('stage') in ('approved', 'finished') and bool(seen.get('running'))
    if not runs:
        data, seen = waiting_request()
    wanted, items = data['wanted'] if runs else seen['wanted'], []

    def item(name, reason, good):
        items.append({'name': name, 'ok': not reason, 'text': reason or good})

    quiet = int(time.time()) - seen.get('at', 0)
    item('VPS mới đang chạy' if runs else 'VPS mới đang chờ', '' if quiet <= FRESH else 'không liên lạc từ %d giây trước. Mở lại trang của VPS mới.' % quiet, 'đang liên lạc với VPS này')
    try:
        address = socket.getaddrinfo(wanted['host'], None, socket.AF_INET)[0][4][0]
    except (OSError, UnicodeError):
        item('Địa chỉ ' + wanted['host'], 'không tìm thấy IP của tên miền này. Kiểm tra bản ghi DNS.', '')
    else:
        name = wanted['host'] != address
        item('Địa chỉ ' + wanted['host'], '', 'trỏ tới ' + address if name else 'là địa chỉ IP')
        for kind, port in (('tcp', wanted['port']), ('udp', wanted['udp'])):
            if runs and kind == 'udp':
                items.append({'name': 'UDP %d' % port, 'ok': None, 'text': 'WireGuard không trả lời lượt thử nên không kiểm tra được từ đây. TCP đạt mà máy vẫn không sang thì mở UDP này ở cả hai lớp tường lửa.'})
                continue
            reason = serves(address, port, wait) if runs else probe(dict(wanted, host=address), data['key'], data['id'], kind, wait)
            if reason and name:
                reason += ' Tên miền phải trỏ thẳng vào IP của VPS mới, không qua proxy hay tunnel của Cloudflare.'
            item('%s %d' % (kind.upper(), port), reason, 'VPS mới trả lời đúng')
    if runs:
        pass  # Its interface is up.
    elif 'problems' in seen:
        item('Interface trên VPS mới', ' '.join(seen['problems']), 'không trùng tên hay dải IP')
    else:
        item('Interface trên VPS mới', '', 'bản cũ hơn 90 nên không tự báo; nếu trùng, nó sẽ báo sau khi đồng ý')
    return {'ok': all(i['ok'] is not False for i in items), 'items': items, 'code': code(data['key'], wanted), 'at': time.time(), 'runs': runs}


def approve(form):
    if form.get('approve') is not True:
        if not old_view():
            raise Invalid('Không có yêu cầu chuyển nào đang chờ.')
        if frozen():
            raise Invalid('Lần chuyển này đã được đồng ý.')
        cancel()
        return {'ok': True}
    data, seen = waiting_request()
    if form.get('code') != code(data['key'], seen['wanted']):
        raise Invalid('Yêu cầu vừa thay đổi. Hãy so lại mã.')
    found = check()  # Again: a port may have been closed since the page showed the result.
    if found['code'] != form['code']:
        raise Invalid('Yêu cầu vừa thay đổi. Hãy so lại mã.')
    if found['ok']:
        write(MINE, dict(data, stage='approved', wanted=seen['wanted'], approved=int(time.time())))
    return found


def cancel():
    """Forget the move. Agents that already went over stay with the new VPS; the others are no longer told to go."""
    MINE.unlink(missing_ok=True)
    SEEN.unlink(missing_ok=True)


def redo():
    """Take the approval back while the new VPS does not run yet. The same file stays valid."""
    data = role('old')
    if data.get('stage') != 'approved':
        raise Invalid('Không có lần chuyển nào đã đồng ý.')
    if read(SEEN).get('running'):
        raise Invalid('VPS mới đã chạy với dữ liệu này nên không làm lại được. Tắt VPS mới rồi xóa trạng thái chuyển.')
    SEEN.unlink(missing_ok=True)
    data = {k: v for k, v in data.items() if k not in ('wanted', 'approved')}
    write(MINE, dict(data, stage='offered', expires=max(data['expires'], int(time.time()) + 86400)))


def finish(machines=()):
    data = role('old')
    if data.get('stage') != 'approved':
        raise Invalid('Chưa có lần chuyển nào được đồng ý.')
    if not read(SEEN).get('running'):
        raise Invalid('VPS mới chưa chạy nên chưa kết thúc được.')
    try:
        address = socket.getaddrinfo(data['wanted']['host'], None, socket.AF_INET)[0][4][0]
        reason = serves(address, data['wanted']['port'])
    except (OSError, UnicodeError):
        reason = 'không tìm thấy IP của tên miền này.'
    if reason:  # Everybody would be cut off.
        raise Invalid('Chưa kết thúc, vì VPS mới (%s, TCP %d) %s' % (data['wanted']['host'], data['wanted']['port'], reason))
    write(MINE, dict(data, stage='finished', finished=int(time.time()), machines=list(machines)))


def resume():
    data = role('old')
    if data.get('stage') != 'finished':
        raise Invalid('VPS này không ở trạng thái đã chuyển.')
    cancel()


# --- Old VPS, sync server

def fresh(request):
    now, stamp, nonce = time.time(), request.get('timestamp'), request.get('nonce')
    if type(stamp) is not int or abs(now - stamp) > 120 or not isinstance(nonce, str) or not 16 <= len(nonce) <= 64:
        return False
    with _LOCK:
        for old in [n for n, end in _NONCES.items() if end < now]:
            del _NONCES[old]
        if nonce in _NONCES:
            return False
        _NONCES[nonce] = now + 300
    return True


def call_back(data, seen):
    """Look at the new VPS beside this answer, at most every ten seconds, and add the last result to `seen`."""
    runs = data['stage'] != 'offered'
    if _REPORTS:
        seen['reports'] = dict(seen.get('reports', {}), **_REPORTS)
    now, last = time.time(), _CHECKED.get('result')
    if last and (last['runs'] != runs or last['code'] != code(data['key'], data.get('wanted') or seen['wanted'])):
        last = None  # Of an earlier request.
    if last:
        seen['checked'] = last
        if runs and last['ok'] and not seen.get('confirmed'):
            seen['confirmed'] = True
            note('đã báo các máy đổi Controller sang ' + where(data['wanted']))
    else:
        seen.pop('checked', None)

    def look():
        try:
            found = _CHECKED['result'] = check(3)
            state = [found['runs'], found['code']] + [i['ok'] for i in found['items']]
            if state != _CHECKED.get('noted'):
                _CHECKED['noted'] = state
                bad = ['%s: %s' % (i['name'], i['text']) for i in found['items'] if i['ok'] is False]
                note('gọi thử sang VPS mới chưa đạt. ' + ' '.join(bad) if bad else 'gọi thử sang VPS mới đạt')
        except Invalid:
            pass  # Cancelled meanwhile.
        finally:
            _CHECKED['busy'] = False
    write(SEEN, seen)
    if not _CHECKED.get('busy') and (not last or now - last['at'] > 10):
        _CHECKED['busy'] = True
        threading.Thread(target=look, daemon=True).start()
    return {name: value for name, value in (('checked', last), ('reports', seen.get('reports'))) if value}


def serve(request, source=''):
    """One signed question of the new VPS."""
    data = role('old')
    body = {k: v for k, v in request.items() if k != 'mac'}
    if (not data or request.get('id') != data['id'] or not isinstance(request.get('mac'), str)
            or not hmac.compare_digest(request['mac'].encode(), sign(data['key'], 'ask', body).encode()) or not fresh(request)):
        return {'status': 'error', 'message': 'invalid request'}
    answer = respond(data, request, source)
    return {'status': 'ok', 'answer': answer, 'mac': sign(data['key'], request['nonce'], answer)}


def respond(data, request, source=''):
    now, action, seen = int(time.time()), request.get('action'), read(SEEN)
    seen = seen if seen.get('id') == data['id'] else {'id': data['id']}
    if data['stage'] == 'offered':
        if data['expires'] < now:
            return {'state': 'gone'}
        if action == 'ask':
            try:
                wanted = place(*(request.get(k) for k in ('host', 'port', 'udp')))
            except Invalid:
                return {'state': 'gone'}
            said = request.get('problems')
            if isinstance(said, list):  # From version 90.
                seen['problems'] = [str(text)[:200] for text in said[:5]]
            if seen.get('wanted') != wanted:
                note('VPS mới %s xin nhận chuyển' % where(wanted))
            return {'state': 'waiting', **call_back(data, dict(seen, wanted=wanted, at=now))}
        data = read(STATE / 'settings.json')
        return {'state': 'waiting', 'you': source, 'settings': {'interface': data.get('interface', ''), 'network': data.get('network', ''), 'port': data.get('port', 0), 'udp': current_udp(data)}}
    if action == 'part' and type(request.get('offset')) is int and request['offset'] >= 0:
        if request['offset'] == 0 and seen.pop('failed', None):
            write(SEEN, seen)
        content = _BACKUP.get(data['id'])
        if content is None or request['offset'] == 0:
            settings = read(STATE / 'settings.json')
            note('đang giao dữ liệu cho VPS mới')
            content = _BACKUP[data['id']] = everything(settings, data['key'], {})[0]
        if request['offset'] + PART >= len(content):
            _BACKUP.pop(data['id'], None)  # That was the last part; it holds every key.
        return {'state': data['stage'], 'size': len(content), 'sha256': hashlib.sha256(content).hexdigest(),
                'data': base64.b64encode(content[request['offset']:request['offset'] + PART]).decode()}
    if action == 'running' and data['stage'] in ('approved', 'finished') and isinstance(request.get('arrived'), list):
        if not seen.get('running'):
            note('VPS mới đã chạy với dữ liệu của VPS này')
        for ip in [str(ip)[:15] for ip in request['arrived'][:256] if ip not in seen.get('arrived', [])]:
            note('đã đổi Controller, %s đã sang VPS mới' % called(ip), ip)
        return {'state': data['stage'], **call_back(data, dict(seen, running=True, at=now, arrived=[str(ip)[:15] for ip in request['arrived'][:256]]))}
    if action == 'failed':
        write(SEEN, dict(seen, failed=str(request.get('message'))[:300], at=now))
        note('VPS mới báo lỗi: ' + str(request.get('message'))[:300])
    return {'state': data['stage']}


def direction():
    """Where a machine that asks from outside has to go. `final`: this VPS does not come back by itself."""
    data = role('old')
    if data.get('stage') == 'finished' or data.get('stage') == 'approved' and read(SEEN).get('confirmed'):
        return {'state': data['stage'], 'move': dict(data['wanted'], id=data['id'], public_key=data['public_key'], final=data['stage'] == 'finished')}
    return {'state': 'here'}


def report(ip, text):
    data = role('old')
    if data.get('stage') not in ('approved', 'finished') or _REPORTS.get(ip) == text:
        return
    _REPORTS[ip] = text
    with _LOCK:
        seen = read(SEEN)
        if seen.get('id') == data['id']:
            write(SEEN, dict(seen, reports=dict(seen.get('reports', {}), **_REPORTS)))
    note('%s chưa sang được: %s' % (called(ip), text), ip)


def instruction(gateway=''):
    """For the signed list of every agent, once the new VPS runs and was reached from here. There it also notes who came."""
    if not MINE.exists():
        return None
    data = read(MINE)
    if data.get('role') == 'old' and data.get('stage') == 'approved' and read(SEEN).get('confirmed'):
        return {'move': dict(data['wanted'], id=data['id'], public_key=data['public_key'])}
    if data.get('role') == 'new' and data.get('stage') in ('running', 'done'):
        if gateway and gateway not in mover_arrived():
            with _LOCK:
                before = mover_arrived()
                write(SEEN, {'id': data['id'], 'arrived': sorted({gateway, *before})})
            if gateway not in before:
                note('đã đổi Controller, %s đã sang VPS này' % called(gateway), gateway)
        return {'moved_here': data['id']}
    return None


# --- New VPS

def ask(data, action, patience=10, **fields):
    """A signed question to the old VPS. OSError when it does not answer."""
    body = {'cmd': 'move_v1', 'id': data['id'], 'action': action, 'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), **fields}
    with socket.create_connection((data['host'], data['port']), patience) as link:
        link.settimeout(60 if patience == 10 else patience)  # The old VPS makes a new backup for the first part.
        link.sendall(json.dumps(dict(body, mac=sign(data['key'], 'ask', body))).encode() + b'\n')
        got = bytearray()
        while b'\n' not in got:
            piece = link.recv(65536)
            if not piece:
                break
            got += piece
            if len(got) > 1024 * 1024:
                raise OSError('too long')
    try:
        reply = json.loads(bytes(got))
        if reply.get('status') != 'ok':
            return {'state': 'gone'}
        good = hmac.compare_digest(str(reply['mac']).encode(), sign(data['key'], body['nonce'], reply['answer']).encode())
    except (ValueError, KeyError, AttributeError, TypeError):
        raise OSError('no answer') from None
    if not good:
        raise OSError('signature')
    return reply['answer']


def hello(offered):
    """Right after the file was read: (whether the old VPS takes requests, None without an answer; the address it sees)."""
    try:
        answer = ask(offered, 'hello', patience=4)
        return answer['state'] != 'gone', public(answer.get('you'))
    except (OSError, ValueError, KeyError, TypeError):
        return None, ''


def fetch(data):
    content, first = b'', None
    while first is None or len(content) < first['size']:
        got = ask(data, 'part', offset=len(content))
        if 'data' not in got:
            raise OSError('no data')
        first = first or got
        piece = base64.b64decode(got['data'])
        if not piece or got['sha256'] != first['sha256'] or first['size'] > 64 * 1024 * 1024:
            raise OSError('changed')
        content += piece
    if hashlib.sha256(content).hexdigest() != first['sha256']:
        raise OSError('checksum')
    return content


class Doors:
    """Answers the test of the old VPS on both ports until the real programs take them."""
    def __init__(self, data):
        self.data, self.sockets, self.threads, self.open = data, [], [], False
        try:
            for kind, port in ((socket.SOCK_STREAM, data['wanted']['port']), (socket.SOCK_DGRAM, data['wanted']['udp'])):
                door = socket.socket(socket.AF_INET, kind)
                self.sockets.append(door)
                if os.name == 'posix' and kind == socket.SOCK_STREAM:
                    door.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                door.bind(('0.0.0.0', port))
                door.settimeout(1)
        except OSError:
            self.close()
            raise Invalid('Port %d trên VPS này đang có chương trình khác dùng.' % port) from None
        self.open = True
        self.sockets[0].listen(4)
        for target in (self.tcp, self.udp):
            self.threads.append(threading.Thread(target=target, daemon=True))
            self.threads[-1].start()

    def reply(self, question):
        try:
            asked = json.loads(question)
            if asked['id'] == self.data['id'] and hmac.compare_digest(asked['mac'].encode(), sign(self.data['key'], 'probe', asked['nonce']).encode()):
                return sign(self.data['key'], 'here', asked['nonce']).encode()
        except (ValueError, KeyError, TypeError, AttributeError):
            pass
        return b''

    def tcp(self):
        while self.open:
            try:
                link, _ = self.sockets[0].accept()
                with link:
                    link.settimeout(3)
                    answer = self.reply(link.recv(512))
                    if answer:
                        link.sendall(answer)
            except OSError:
                continue

    def udp(self):
        while self.open:
            try:
                question, source = self.sockets[1].recvfrom(512)
                answer = self.reply(question)  # Never longer than the question, and only for the secret.
                if answer:
                    self.sockets[1].sendto(answer, source)
            except OSError:
                continue

    def close(self):
        """The ports are free when this returns. Linux keeps a port as long as a thread still waits on it,
        also after its socket was closed, so the threads have to end first."""
        self.open = False
        for thread in self.threads:
            if thread is not threading.current_thread():
                thread.join(5)
        for door in self.sockets:
            door.close()


class Mover(threading.Thread):
    """Runs on the new VPS from the request until everybody has arrived. `install(content, data)` does the installation,
    `problems(data)` lists what would stop it."""
    current = None

    def __init__(self, install, arrived, problems=lambda data: [], expected=lambda: []):
        super().__init__(daemon=True)
        if Mover.current:  # Pressing "again" quickly: only one of them may go on.
            Mover.current.stop()
        self.expected, self.reports, self.ended = expected, {}, False
        self.problems, self.found, self.looked, self.checked, self.since = problems, [], None, None, time.monotonic()
        self.install, self.arrived, self.stopping, self.doors, self.trouble = install, arrived, threading.Event(), None, ''
        if role('new').get('stage') == 'asking':
            self.doors = Doors(role('new'))
        Mover.current = self

    def shut(self):
        if self.doors:
            doors, self.doors = self.doors, None
            doors.close()

    def stop(self):
        self.stopping.set()
        self.shut()

    def run(self):
        while not self.stopping.wait(2):
            data = role('new')
            try:
                if data.get('stage') == 'asking':
                    self.wait_for_approval(data)
                elif data.get('stage') == 'running':
                    answer = ask(data, 'running', arrived=self.arrived())
                    self.checked = answer.get('checked')
                    self.reports = answer.get('reports') or {}
                    if answer['state'] == 'finished' and not self.ended:
                        self.ended = True
                        note('VPS cũ %s đã kết thúc, VPS này quản lý toàn bộ' % data['host'])
                    if answer['state'] == 'gone' and self.ended:  # Its data was deleted; it manages something else now.
                        write(MINE, dict(data, stage='done'))
                        note('VPS cũ %s đã xóa dữ liệu của lần chuyển' % data['host'])
                        break
                    if self.ended and set(self.expected()) <= set(self.arrived()):
                        self.stopping.wait(1)
                        ask(data, 'running', arrived=self.arrived())  # So that the old page shows everybody too.
                        write(MINE, dict(data, stage='done'))
                        note('mọi máy đã sang VPS này')
                        break
                    self.stopping.wait(3)
                elif data or not MINE.exists():
                    break
                self.trouble = ''
            except OSError:
                self.trouble = 'VPS cũ đã kết thúc và không còn trả lời. Máy còn thiếu phải sửa Địa chỉ VPS ngay trên máy đó.' if self.ended else 'Chưa liên lạc được với VPS cũ. Trang tự thử lại.'
            except Exception as exc:  # A strange answer must not end this thread: the page would wait for ever.
                self.trouble = 'VPS cũ trả lời không đúng (%s). Trang tự thử lại.' % type(exc).__name__
        self.shut()

    def wait_for_approval(self, data):
        if self.looked is None or time.monotonic() - self.looked > 10:
            self.found, self.looked = self.problems(data), time.monotonic()
        answer = ask(data, 'ask', problems=self.found, **data['wanted'])
        self.checked = answer.get('checked')
        if answer['state'] == 'gone':
            write(MINE, dict(data, stage='refused'))
            note('VPS cũ không nhận yêu cầu')
        elif answer['state'] == 'approved':
            note('VPS cũ đã đồng ý, đang nhận dữ liệu')
            content = fetch(data)
            if self.stopping.is_set():
                return
            self.shut()  # The real programs need the ports.
            try:
                self.install(content, data)
            except Exception as exc:
                text = str(exc) if isinstance(exc, ValueError) else 'Lỗi %s' % type(exc).__name__
                note('chưa cài được dữ liệu từ VPS cũ: ' + text)
                write(MINE, dict(data, stage='failed', message=text))
                try:
                    ask(data, 'failed', message=text)  # So that the old VPS shows it too.
                except OSError:
                    pass
                return
            write(MINE, dict(data, stage='running', since=int(time.time())))
            note('đã nhận dữ liệu từ VPS cũ %s, Controller chạy tại đây' % data['host'])


def new_view(machines=()):
    data = role('new')
    if not data:
        return None
    if data['stage'] == 'done':
        return {'role': 'new', 'stage': 'done', 'from': data['host'], 'wanted': None, 'checked': None}
    mover, arrived = Mover.current, mover_arrived()
    return {'role': 'new', 'stage': data['stage'], 'wanted': data.get('wanted'), 'code': code(data['key'], data['wanted']) if data.get('wanted') else '', 'message': data.get('message', ''),
            'from': data['host'], 'trouble': mover.trouble if mover else '', 'problems': mover.found if mover else [], 'checked': mover.checked if mover else None, 'older': bool(mover and not mover.checked and not mover.trouble and time.monotonic() - mover.since > 30), 'ended': bool(mover and mover.ended),
            'machines': [dict(m, arrived=m['wg_ip'] in arrived, report=(mover.reports if mover else {}).get(m['wg_ip'], '')) for m in machines]}


def mover_arrived():
    """Agents that fetched their list on the new VPS."""
    seen = read(SEEN)
    return seen.get('arrived', []) if seen.get('id') == role('new').get('id') else []


def begin(offered, wanted, old):
    """Start asking. `offered` is the move part of the file, `old` its settings."""
    if not re.fullmatch(HOST, str(offered.get('host'))) or type(offered.get('port')) is not int or not isinstance(offered.get('key'), str) or len(offered['key']) < 32:
        raise Invalid('Phần dùng để chuyển VPS trong file không hợp lệ.')
    if Mover.current:
        Mover.current.stop()
    SEEN.unlink(missing_ok=True)
    write(MINE, {'role': 'new', 'id': str(offered['id']), 'key': offered['key'], 'host': offered['host'], 'port': offered['port'], 'wanted': wanted, 'stage': 'asking',
                 'interface': str(old.get('interface', '')), 'network': str(old.get('network', ''))})


def again():
    """After a failure on the new VPS: the approval of the old one still holds."""
    data = role('new')
    if data.get('stage') != 'failed':
        raise Invalid('Không có lần chuyển nào cần thử lại.')
    data.pop('message', None)
    write(MINE, dict(data, stage='asking'))


def fail(text):
    write(MINE, dict(role('new'), stage='failed', message=text))
    note('chưa nhận chuyển được: ' + text)


def close():
    """The new VPS no longer reports. Agents still learn that they are at the right place."""
    if Mover.current:
        Mover.current.stop()
    data = role('new')
    if data.get('stage') in ('running', 'done'):
        write(MINE, dict(data, stage='done'))
    else:
        cancel()
