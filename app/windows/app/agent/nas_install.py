"""Stage and approve a WireGuard interface selection without changing host routes."""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from html import escape
from urllib.parse import parse_qs, urlsplit

from nas_console import CSRF, send
from nas_interfaces import READER, valid_name

PENDING = 'interface-pending.json'
ACTIVE = 'interface-active.json'
COMPLETE = 'install-complete.json'
INSTALL_LOCK = threading.RLock()


def installed(directory):
    return (Path(directory) / COMPLETE).exists()


def complete(directory, selection):
    with INSTALL_LOCK:
        directory = Path(directory)
        if not installed(directory):
            write_record(directory / COMPLETE, {'version': 1, 'interface': selection['interface'],
                         'wg_ip': selection['wg_ip'], 'completed_at': int(time.time())})


def read_record(path):
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return None
    if not isinstance(data, dict) or data.get('version') != 1:
        raise ValueError('Invalid interface selection')
    return data


def write_record(path, data):
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.interface-', delete=False) as f:
            temp = Path(f.name)
            f.write(json.dumps(data, sort_keys=True) + '\n')
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def inspect_interface(name):
    if not valid_name(name) or name not in READER.interfaces():
        raise ValueError('Unknown WireGuard interface')
    public = subprocess.run(['wg', 'show', name, 'public-key'], check=True,
                            capture_output=True, text=True, timeout=5).stdout.strip()
    if len(base64.b64decode(public, validate=True)) != 32:
        raise ValueError('Invalid WireGuard public key')
    output = subprocess.run(['ip', '-j', '-4', 'address', 'show', 'dev', name], check=True,
                            capture_output=True, text=True, timeout=5).stdout
    addresses = []
    for item in json.loads(output):
        if item.get('ifname') == name:
            for addr in item.get('addr_info', []):
                if addr.get('family') == 'inet':
                    addresses.append(str(ipaddress.IPv4Address(addr['local'])))
    return public, sorted(set(addresses))


def candidate(name, ip):
    ip = str(ipaddress.IPv4Address(ip))
    public, addresses = inspect_interface(name)
    if ip not in addresses:
        raise ValueError('IP is not assigned to interface')
    return {'version': 1, 'interface': name, 'wg_ip': ip, 'public_key': public}


def validate(data):
    if not data or candidate(data.get('interface'), data.get('wg_ip')) != data:
        raise ValueError('Interface identity changed')
    return data


def startup(directory, mode, cfg):
    directory = Path(directory)
    selected = read_record(directory / PENDING) if mode == 'shadow' else None
    if selected is None:
        selected = read_record(directory / ACTIVE)
    if selected is not None:
        validate(selected)
        cfg['interface'], cfg['wg_ip'] = selected['interface'], selected['wg_ip']


def save(directory, name, ip):
    data = candidate(name, ip)
    write_record(Path(directory) / PENDING, data)


def approve(directory, mode, cfg, verified):
    if mode != 'shadow' or not verified:
        raise ValueError('A fresh successful shadow check is required')
    directory = Path(directory)
    data = validate(read_record(directory / PENDING))
    if verified != data:
        raise ValueError('Shadow verified a different identity')
    if (data['interface'], data['wg_ip']) != (cfg['interface'], cfg['wg_ip']):
        raise ValueError('Restart shadow with pending selection first')
    write_record(directory / ACTIVE, data)
    complete(directory, data)


def get(handler, directory, mode, cfg):
    if installed(directory):
        return send(handler, 303, location='/?tab=dashboard&notice=installed')
    try:
        body = page(directory, mode, cfg)
    except (ValueError, OSError, subprocess.SubprocessError):
        return send(handler, 503, b'Interface discovery unavailable.')
    return send(handler, 200, body)


def page(directory, mode, cfg):
    options = []
    for name in READER.interfaces():
        try:
            _, addresses = inspect_interface(name)
        except (ValueError, OSError, subprocess.SubprocessError):
            continue
        for ip in addresses:
            selected = ' selected' if (name, ip) == (cfg.get('interface'), cfg.get('wg_ip')) else ''
            options.append('<option value="%s"%s>%s · %s</option>' %
                           (escape(name + '|' + ip, quote=True), selected, escape(name), escape(ip)))
    pending = read_record(Path(directory) / PENDING)
    label = (pending['interface'] + ' · ' + pending['wg_ip']) if pending else 'Chưa có'
    return ('''<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Windows Agent Install</title><style>body{font:16px system-ui;background:#0b1220;color:#e4eaf4;max-width:720px;margin:24px auto;padding:0 16px}
section{background:#18263a;border:1px solid #304057;padding:18px;border-radius:12px;margin:14px 0}a{color:#91c5ff}
select,button{font:inherit;padding:9px;border-radius:8px;margin:5px;max-width:100%}button{cursor:pointer;background:#12664f;color:white;border:0}</style></head><body>
<a href="/console">← Console</a><h1>Chọn WireGuard interface</h1>'''
        + '<section><p>Đang chạy: <b>' + escape(str(cfg['interface'])) + ' · ' + escape(str(cfg['wg_ip']))
        + '</b></p><p>Đã lưu chờ: ' + escape(label) + '</p><p>Mode: ' + escape(mode) + '</p></section>'
        + '<section><form method="post" action="/install"><input type="hidden" name="csrf" value="' + CSRF + '">'
        + '<label>Interface và IPv4 <select name="selection" required>' + ''.join(options) + '</select></label>'
        + '<button name="action" value="save">Lưu lựa chọn</button></form>'
        + '<p>Sau khi lưu, khởi động ở shadow để kiểm tra lựa chọn.</p></section>'
        + '<section><form method="post" action="/install"><input type="hidden" name="csrf" value="' + CSRF + '">'
        + '<button name="action" value="approve">Xác nhận sau khi shadow PASS</button></form></section></body></html>').encode()


def post(handler, expected, directory, mode, cfg, verified):
    if not hmac.compare_digest(handler.headers.get('Authorization', ''), expected):
        return send(handler, 401)
    if installed(directory):
        return send(handler, 303, location='/?tab=dashboard&notice=installed')
    if handler.path != '/install':
        return send(handler, 404)
    origin = handler.headers.get('Origin')
    if origin:
        u = urlsplit(origin)
        if u.scheme not in ('http', 'https') or u.netloc != handler.headers.get('Host'):
            return send(handler, 403)
    if handler.headers.get('Content-Type', '').split(';')[0] != 'application/x-www-form-urlencoded':
        return send(handler, 415)
    try:
        size = int(handler.headers.get('Content-Length', '0'))
        if not 0 < size <= 4096:
            return send(handler, 400)
        form = parse_qs(handler.rfile.read(size).decode(), strict_parsing=True)
        if not hmac.compare_digest(form.get('csrf', [''])[0], CSRF):
            return send(handler, 403)
        with INSTALL_LOCK:
            if installed(directory):
                return send(handler, 303, location='/?tab=dashboard&notice=installed')
            action = form.get('action', [''])[0]
            if action == 'save':
                name, ip = form.get('selection', [''])[0].split('|', 1)
                save(directory, name, ip)
            elif action == 'approve':
                try:
                    approve(directory, mode, cfg, verified())
                except ValueError:
                    return send(handler, 409, 'Cần shadow PASS đúng lựa chọn, không có thay đổi dự kiến. Hãy khởi động lại shadow sau khi lưu.'.encode())
                return send(handler, 303, location='/?tab=dashboard')
            else:
                return send(handler, 400)
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        return send(handler, 400, b'Selection could not be validated. Return to /install.')
    return send(handler, 303, location='/install')
