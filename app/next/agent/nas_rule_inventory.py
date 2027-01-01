"""Explicit nft rule inventory and guarded undo for interface rules."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import uuid
from contextlib import contextmanager
from urllib.parse import parse_qs, urlsplit
from html import escape

from nas_console import CSRF
import suite
from nas_interfaces import respond
import nas_gateway_rules as gateway
import nas_install
import nas_legacy_firewall

DIRECTORY = 'gateway-rule-inventory'


def normalize(value):
    if isinstance(value, list):
        return [normalize(v) for v in value]
    if isinstance(value, dict):
        return {k: ({} if k == 'counter' else normalize(v)) for k, v in value.items()}
    return value


def digest(value):
    return hashlib.sha256(json.dumps(normalize(value), sort_keys=True,
                                    separators=(',', ':')).encode()).hexdigest()


def matches(rule, iface):
    for expr in rule.get('expr', []):
        if not isinstance(expr, dict):
            continue
        match = expr.get('match', {})
        if not isinstance(match, dict) or not isinstance(match.get('left'), dict):
            continue
        left = match['left'].get('meta', {})
        if (match.get('op') == '==' and left.get('key') in ('iifname', 'oifname')
                and match.get('right') == iface):
            return True
    return False


def ruleset():
    return json.loads(gateway.nft(['-j', 'list', 'ruleset']))['nftables']


def rules(objects):
    return [o['rule'] for o in objects if 'rule' in o]


def chain_rules(objects, rule):
    return [r for r in rules(objects) if all(r.get(k) == rule.get(k)
            for k in ('family', 'table', 'chain'))]


def inventory(iface, objects):
    return [{'id': digest(r), 'rule': r} for r in rules(objects) if matches(r, iface)]


def directory(state):
    return Path(state) / DIRECTORY


@contextmanager
def locked(state):
    import fcntl
    folder = directory(state)
    folder.mkdir(mode=0o700, exist_ok=True)
    with (folder / 'lock').open('a') as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield folder


@contextmanager
def gateway_lock(state):
    import fcntl
    with (Path(state) / 'gateway-nft.lock').open('a') as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def imported(state):
    record = nas_install.read_record(directory(state) / 'inventory.json')
    return record or {'version': 1, 'rules': []}


def refresh(state, cfg):
    with locked(state) as folder, gateway_lock(state):
        try:
            rows = inventory(cfg['interface'], ruleset())
            nft_error = None
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            rows, nft_error = [], type(exc).__name__
        legacy = nas_legacy_firewall.read(gateway.nas_gateway_check.run, cfg['interface'], cfg['wg_ip'])
        nas_install.write_record(folder / 'inventory.json',
            {'version': 1, 'interface': cfg['interface'], 'rules': rows,
             'legacy': legacy, 'nft_error': nft_error})
    return rows


def delete(state, cfg, mode, rule_id, confirm):
    if mode != 'active' or os.environ.get('NAS_GATEWAY_MANAGEMENT') != '1':
        raise ValueError('Chưa bật quản lý gateway ở chế độ active')
    if not re.fullmatch(r'[0-9a-f]{64}', rule_id) or confirm != 'DELETE ' + rule_id[:8]:
        raise ValueError('Xác nhận xóa không đúng')
    with locked(state) as folder, gateway_lock(state):
        objects = ruleset()
        row = next((r for r in inventory(cfg['interface'], objects) if r['id'] == rule_id), None)
        if not row:
            raise ValueError('Rule đã thay đổi hoặc không còn tồn tại')
        rule = row['rule']
        owned = gateway.status(state)
        is_owned = rule.get('table') == owned.get('table')
        if is_owned and not owned.get('verified'):
            raise ValueError('Bảng agent đã thay đổi ngoài quản lý')
        if rule.get('family') not in ('ip', 'inet') or not isinstance(rule.get('handle'), int):
            raise ValueError('Chỉ hỗ trợ rule nft IPv4 hoặc inet có handle')
        chain = chain_rules(objects, rule)
        index = next(i for i, r in enumerate(chain) if r['handle'] == rule['handle'])
        backup = {'version': 1, 'interface': cfg['interface'], 'rule': rule,
                  'before': digest(chain), 'after': digest(chain[:index] + chain[index+1:]),
                  'index': index, 'state': 'pending', 'owned': is_owned}
        backup_path = folder / ('undo-' + uuid.uuid4().hex + '.json')
        nas_install.write_record(backup_path, backup)
        command = {'delete': {'rule': {k: rule[k] for k in ('family', 'table', 'chain', 'handle')}}}
        gateway.nft(['-j', '-f', '-'], json.dumps({'nftables': [command]}))
        if is_owned:
            update_owned(state, owned['table'])
        backup['state'] = 'deleted'
        nas_install.write_record(backup_path, backup)


def restore(state, mode, filename, confirm):
    if mode != 'active' or os.environ.get('NAS_GATEWAY_MANAGEMENT') != '1':
        raise ValueError('Chưa bật quản lý gateway ở chế độ active')
    if not re.fullmatch(r'undo-[0-9a-f]{32}\.json', filename) or confirm != 'RESTORE':
        raise ValueError('Xác nhận khôi phục không đúng')
    with locked(state) as folder, gateway_lock(state):
        path = folder / filename
        record = nas_install.read_record(path)
        if not record or record.get('state') not in ('deleted', 'pending'):
            raise ValueError('Không có bản sao hợp lệ')
        rule = record['rule']
        owned = gateway.status(state)
        if record.get('owned') and (not owned.get('verified') or owned.get('table') != rule['table']):
            raise ValueError('Bảng agent chưa được xác minh')
        chain = chain_rules(ruleset(), rule)
        if digest(chain) == record['before']:
            raise ValueError('Rule có thể vẫn còn, hãy kiểm tra')
        if digest(chain) != record['after']:
            raise ValueError('Chain đã thay đổi, cần khôi phục thủ công')
        data = {k: rule[k] for k in ('family', 'table', 'chain', 'expr')}
        if 'comment' in rule:
            data['comment'] = rule['comment']
        # nft JSON insert index is zero-based. Append when the original was last.
        if record['index'] < len(chain):
            data['index'] = record['index']
            command = {'insert': {'rule': data}}
        else:
            command = {'add': {'rule': data}}
        script = json.dumps({'nftables': [command]})
        gateway.nft(['-j', '-c', '-f', '-'], script)
        gateway.nft(['-j', '-f', '-'], script)
        if record.get('owned'):
            update_owned(state, rule['table'])
        record['state'] = 'restored'
        nas_install.write_record(path, record)


def add_managed(state, cfg, mode, kind, source, confirm):
    if mode != 'active' or os.environ.get('NAS_GATEWAY_MANAGEMENT') != '1' or confirm != 'ADD':
        raise ValueError('Cần bật quản lý và xác nhận ADD')
    import fcntl
    import ipaddress
    from nas_interfaces import valid_name
    with locked(state), (Path(state) / 'gateway-nft.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        owned = gateway.status(state)
        if not owned.get('verified') or owned.get('interface') != cfg['interface']:
            raise ValueError('Bảng agent chưa được xác minh')
        iface, egress, table = owned['interface'], owned['egress'], owned['table']
        if not valid_name(iface) or not valid_name(egress):
            raise ValueError('Interface không hợp lệ')
        net = ipaddress.IPv4Network(source, strict=True)
        if not net.subnet_of(ipaddress.IPv4Network(owned['source'], strict=True)):
            raise ValueError('CIDR phải nằm trong phạm vi bảng agent')
        templates = {
            'out': f'forward iifname "{iface}" oifname "{egress}" ip saddr {net} accept',
            'return': f'forward iifname "{egress}" oifname "{iface}" ip daddr {net} ct state established,related accept',
            'nat': f'postrouting iifname "{iface}" oifname "{egress}" ip saddr {net} masquerade'}
        if kind not in templates:
            raise ValueError('Loại rule không hợp lệ')
        script = f'add rule ip {table} ' + templates[kind] + '\n'
        gateway.nft(['-c', '-f', '-'], script)
        gateway.nft(['-f', '-'], script)
        update_owned(state, table)


def add_to_imported(state, cfg, mode, target, kind, source, confirm):
    if mode != 'active' or os.environ.get('NAS_GATEWAY_MANAGEMENT') != '1' or confirm != 'ADD':
        raise ValueError('Cần bật quản lý và xác nhận ADD')
    import ipaddress
    from nas_interfaces import valid_name, READER
    with locked(state), gateway_lock(state):
        objects = ruleset()
        row = next((r for r in inventory(cfg['interface'], objects) if r['id'] == target), None)
        if not row:
            raise ValueError('Rule đích đã thay đổi')
        rule = row['rule']
        if rule.get('family') != 'ip' or rule.get('table') == gateway.status(state).get('table'):
            raise ValueError('Chọn chain IPv4 bên ngoài hoặc dùng mục bảng agent')
        chain = next((o['chain'] for o in objects if 'chain' in o and
            o['chain'].get('family') == rule['family'] and
            o['chain'].get('table') == rule['table'] and
            o['chain'].get('name') == rule['chain']), None)
        expected = 'postrouting' if kind == 'nat' else 'forward'
        if kind not in ('out', 'return', 'nat') or not chain or chain.get('hook') != expected:
            raise ValueError('Chain không đúng hook cho loại rule')
        name_pattern = r'[A-Za-z_][A-Za-z0-9_.-]{0,63}'
        if not all(re.fullmatch(name_pattern, rule[k]) for k in ('table', 'chain')):
            raise ValueError('Tên table hoặc chain không được hỗ trợ')
        iface = cfg['interface']
        routes = json.loads(gateway.nas_gateway_check.run(['ip', '-j', '-4', 'route', 'get', '1.1.1.1']))
        egress = routes[0].get('dev') if len(routes) == 1 else None
        if not valid_name(iface) or not valid_name(egress) or egress in READER.interfaces() or egress == 'lo':
            raise ValueError('Egress không hợp lệ')
        net = ipaddress.IPv4Network(source, strict=True)
        if not 24 <= net.prefixlen <= 32 or not net.subnet_of(ipaddress.IPv4Network(cfg['wg_ip'] + '/24', strict=False)):
            raise ValueError('CIDR phải nằm trong subnet WireGuard /24')
        gateway.verify_forward_route(cfg, source, egress)
        expr = {
            'out': f'iifname "{iface}" oifname "{egress}" ip saddr {net} accept',
            'return': f'iifname "{egress}" oifname "{iface}" ip daddr {net} ct state established,related accept',
            'nat': f'iifname "{iface}" oifname "{egress}" ip saddr {net} masquerade'}[kind]
        script = 'add rule ip ' + json.dumps(rule['table']) + ' ' + json.dumps(rule['chain']) + ' ' + expr + '\n'
        gateway.nft(['-c', '-f', '-'], script)
        gateway.nft(['-f', '-'], script)


def update_owned(state, table):
    path = Path(state) / gateway.JOURNAL
    record = nas_install.read_record(path)
    if 'baseline' not in record:
        record['baseline'] = gateway.rule_signatures(record.get('snapshot', []))
    record['snapshot'] = gateway.snapshot(table)
    nas_install.write_record(path, record)


def page(handler, state, cfg, mode, message=''):
    record = imported(state)
    enabled = mode == 'active' and os.environ.get('NAS_GATEWAY_MANAGEMENT') == '1'
    csrf = '<input type="hidden" name="csrf" value="' + CSRF + '">'
    def form(action, content):
        return '<form method="post" action="__WEB_BASE__/gateway/rules">' + csrf + (
            '<input type="hidden" name="action" value="%s">' % action) + content + '</form>'
    rows = []
    legacy_html = ''
    if record.get('interface') == cfg['interface']:
        legacy = record.get('legacy', {})
        legacy_rows = ''.join('<tr><td>' + escape(r['table']) + '</td><td><code>' +
            escape(r['rule']) + '</code></td></tr>' for r in legacy.get('rules', []))
        legacy_html = ('<section><h2>iptables legacy · chỉ đọc</h2><p>' +
            ('Đọc được' if legacy.get('available') else 'Chưa đọc được') +
            '</p><table>' + legacy_rows + '</table><p>' +
            escape(str(legacy.get('errors', []))) + '</p></section>')
        for row in record['rules']:
            r, ident = row['rule'], row['id']
            controls = ''
            if enabled:
                controls = form('delete', '<input type="hidden" name="id" value="' + ident +
                    '"><input name="confirm" placeholder="DELETE ' + ident[:8] +
                    '" required><button>Xóa rule</button>')
            rows.append('<section><b>' + escape(' / '.join(str(r.get(k, '')) for k in
                    ('family', 'table', 'chain', 'handle'))) + '</b><details><summary>Chi tiết</summary><pre>' +
                escape(json.dumps(r, ensure_ascii=False, indent=2)) + '</pre></details>' + controls + '</section>')
    extra = ''
    if enabled:
        extra = form('add', '<select name="kind"><option value="out">Forward ra</option>'
            '<option value="return">Forward về</option><option value="nat">NAT</option></select>'
            '<input name="source" placeholder="CIDR trong bảng agent" required>'
            '<input name="confirm" placeholder="ADD" required><button>Thêm vào bảng agent</button>')
        targets = ''.join('<option value="' + row['id'] + '">' +
            escape(' / '.join(str(row['rule'].get(k, '')) for k in ('table', 'chain', 'handle'))) +
            '</option>' for row in record.get('rules', []) if row['rule'].get('family') == 'ip'
            and record.get('interface') == cfg['interface'])
        if targets:
            extra += form('add_imported', '<label>Chain từ rule đã nhập <select name="target">' + targets +
                '</select></label><select name="kind"><option value="out">Forward ra</option>'
                '<option value="return">Forward về</option><option value="nat">NAT</option></select>'
                '<input name="source" placeholder="CIDR client" required>'
                '<input name="confirm" placeholder="ADD" required><button>Thêm vào chain hiện có</button>')
        for path in sorted(directory(state).glob('undo-*.json')):
            backup = nas_install.read_record(path)
            if backup and backup.get('state') in ('deleted', 'pending'):
                extra += form('restore', '<input type="hidden" name="file" value="' + escape(path.name, quote=True) +
                    '"><span>' + escape(path.name) + '</span> <input name="confirm" placeholder="RESTORE" required>'
                    '<button>Khôi phục</button>')
    body = ('''<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Rule gateway</title><style>body{font:16px system-ui;background:#0b1220;color:#e4eaf4;max-width:900px;margin:24px auto;padding:16px}
    a{color:#91c5ff}section{background:#18263a;border-radius:10px;padding:12px;margin:10px 0}pre{white-space:pre-wrap;overflow-wrap:anywhere}
    button,input,select{font:inherit;padding:7px;margin:4px;max-width:100%}button{cursor:pointer}</style>
    <p><a href="__WEB_BASE__/gateway">← Internet và firewall</a></p><h1>Rule của interface</h1>'''
    + '<p>Interface ' + escape(cfg['interface']) + '</p><p role="status">' + escape(message) + '</p>'
    + form('refresh', '<button>Nhập và kiểm tra lại rule hiện có</button>')
    + '<p>nft hỗ trợ quản lý rule khớp interface. iptables legacy chỉ hiển thị.</p>'
    + '<p>Xóa rule hiện có có thể ngắt mạng. Mỗi lần xóa lưu bản sao để khôi phục.</p>'
    + '<p>Lỗi nft: ' + escape(str(record.get('nft_error') or 'Không ghi nhận')) + '</p>'
    + ''.join(rows) + legacy_html + '<section><h2>Quản lý</h2>' + extra + '</section></html>').encode()
    return respond(handler, 200, body, 'text/html; charset=utf-8')


def post(handler, expected, state, cfg, mode):
    if not hmac.compare_digest(handler.headers.get('Authorization', ''), expected):
        return respond(handler, 401, b'Unauthorized', 'text/plain')
    origin = handler.headers.get('Origin')
    if origin:
        u = urlsplit(origin)
        if u.scheme not in ('http', 'https') or u.netloc != handler.headers.get('Host'):
            return respond(handler, 403, b'Forbidden', 'text/plain')
    if handler.headers.get('Content-Type', '').split(';')[0] != 'application/x-www-form-urlencoded':
        return respond(handler, 415, b'Unsupported media type', 'text/plain')
    try:
        size = int(handler.headers.get('Content-Length', '0'))
        if not 0 < size <= 4096:
            raise ValueError('Invalid request size')
        form = parse_qs(handler.rfile.read(size).decode(), strict_parsing=True, max_num_fields=6)
        get = lambda key: form.get(key, [''])[0]
        if not hmac.compare_digest(get('csrf'), CSRF):
            return respond(handler, 403, b'Forbidden', 'text/plain')
        action = get('action')
        if action == 'refresh':
            refresh(state, cfg)
        elif action == 'delete':
            delete(state, cfg, mode, get('id'), get('confirm'))
            refresh(state, cfg)
        elif action == 'restore':
            restore(state, mode, get('file'), get('confirm'))
            refresh(state, cfg)
        elif action == 'add':
            add_managed(state, cfg, mode, get('kind'), get('source'), get('confirm'))
            refresh(state, cfg)
        elif action == 'add_imported':
            add_to_imported(state, cfg, mode, get('target'), get('kind'), get('source'), get('confirm'))
            refresh(state, cfg)
        else:
            raise ValueError('Unknown action')
        if action != 'refresh':
            suite.tell('sửa rule Internet và firewall', ' · '.join(filter(None, (action, get('kind')[:40], get('source')[:80]))))
    except ValueError as exc:
        suite.tell('sửa rule Internet và firewall', '', exc)
        return page(handler, state, cfg, mode, str(exc))
    except (OSError, subprocess.SubprocessError, KeyError, StopIteration):
        suite.tell('sửa rule Internet và firewall', '', 'lệnh thất bại')
        return page(handler, state, cfg, mode, 'Thao tác thất bại hoặc bị gián đoạn. Kiểm tra trạng thái và bản sao trước khi thử lại.')
    handler.send_response(303)
    handler.send_header('Location', __import__('nas_web').url('/gateway/rules'))
    handler.send_header('Content-Length', '0')
    handler.end_headers()
