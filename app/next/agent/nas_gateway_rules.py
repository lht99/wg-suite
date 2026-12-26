"""Explicitly managed, isolated nftables forwarding/NAT table."""
import hmac
from collections import Counter
import ipaddress
import json
import os
import re
import subprocess
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from html import escape
from nas_console import CSRF
import suite
from nas_interfaces import respond

import nas_gateway_check
import store
import wg_tunnel
import nas_install
from nas_interfaces import valid_name, READER

JOURNAL = 'gateway-nft.json'


def nft(args, script=None):
    return subprocess.run(['nft'] + args, input=script, capture_output=True,
                          text=True, timeout=10, check=True).stdout


def prerequisites(cfg, state, report=None):
    """Writes must inspect afresh; the read-only page reuses its own report."""
    if report is None:
        report = nas_gateway_check.inspect(cfg, state)
    checks = {c['name']: c for c in report['checks']}
    for key in ('wireguard_identity', 'ipv4_forward', 'default_egress', 'wireguard_routes', 'policy_rules'):
        if not checks[key]['ok']:
            raise ValueError('Chưa đạt ' + key)
    if checks['policy_rules']['detail']['review_required']:
        raise ValueError('Có policy routing riêng, cần quản trị viên kiểm tra')
    egress = checks['default_egress']['detail']['dev']
    if not valid_name(egress) or egress in READER.interfaces() or egress == 'lo':
        raise ValueError('Egress không hợp lệ')
    return egress


def spec(cfg, egress, source, table):
    iface = cfg['interface']
    if not valid_name(iface) or not valid_name(egress) or not re.fullmatch(r'wgagent_[0-9a-f]{32}', table):
        raise ValueError('Tên không hợp lệ')
    net = ipaddress.IPv4Network(source, strict=True)
    address = ipaddress.IPv4Address(cfg['wg_ip'])
    if not 24 <= net.prefixlen <= 32 or address not in net or iface == egress:
        raise ValueError('CIDR phải chứa IP gateway và có prefix /24 đến /32')
    return (f'create table ip {table}\n'
            f'add chain ip {table} forward {{ type filter hook forward priority -1; policy accept; }}\n'
            f'add rule ip {table} forward iifname "{iface}" oifname "{egress}" ip saddr {net} accept\n'
            f'add rule ip {table} forward iifname "{egress}" oifname "{iface}" ip daddr {net} ct state established,related accept\n'
            f'add chain ip {table} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n'
            f'add rule ip {table} postrouting iifname "{iface}" oifname "{egress}" ip saddr {net} masquerade\n')


def verify_forward_route(cfg, source, egress):
    net = ipaddress.IPv4Network(source, strict=True)
    sample = net.network_address if net.prefixlen == 32 else next(net.hosts())
    if str(sample) == cfg['wg_ip'] and net.num_addresses > 2:
        sample += 1
    routes = json.loads(nas_gateway_check.run(['ip', '-j', '-4', 'route', 'get', '1.1.1.1',
                         'from', str(sample), 'iif', cfg['interface']]))
    if len(routes) != 1 or routes[0].get('dev') != egress or routes[0].get('multipath'):
        raise ValueError('Route forward không khớp egress đã chọn')


def snapshot(table):
    raw = json.loads(nft(['-j', 'list', 'table', 'ip', table]))
    return [item for item in raw['nftables'] if 'metainfo' not in item]


def rule_signatures(objects):
    return [json.dumps({k: v for k, v in item['rule'].items() if k != 'handle'},
                       sort_keys=True, separators=(',', ':'))
            for item in objects if 'rule' in item]


def external_review(owned=None):
    """Conservatively flag other base chains; verdicts can depend on chain order."""
    objects = json.loads(nft(['-j', 'list', 'ruleset']))['nftables']
    chains = []
    for item in objects:
        c = item.get('chain', {})
        if (c.get('family') in ('ip', 'inet') and c.get('table') != owned and
                c.get('hook') in ('forward', 'postrouting')):
            chains.append({k: c.get(k) for k in ('family', 'table', 'name', 'hook', 'policy')})
    legacy_review = False
    for table, chain in (('filter', 'FORWARD'), ('nat', 'POSTROUTING')):
        legacy = subprocess.run(['iptables-legacy', '-w', '3', '-t', table, '-S', chain],
                                capture_output=True, text=True, timeout=5,
                                env=dict(os.environ, XTABLES_LOCKFILE='/tmp/wgagent-xtables.lock'))
        if legacy.returncode:
            return {'review_required': True, 'chains': chains, 'legacy': 'unavailable'}
        legacy_review |= any(line != '-P ' + chain + ' ACCEPT' for line in legacy.stdout.splitlines())
    return {'review_required': bool(chains or legacy_review), 'chains': chains,
            'legacy': 'review' if legacy_review else 'default accept'}


def write(path, data):
    nas_install.write_record(path, data)


def status(state):
    record = nas_install.read_record(Path(state) / JOURNAL)
    if not record:
        return {'managed': False}
    table = record.get('table', '')
    if not re.fullmatch(r'wgagent_[0-9a-f]{32}', table):
        raise ValueError('Nhật ký gateway không hợp lệ')
    try:
        matches = bool(record.get('snapshot')) and snapshot(table) == record['snapshot']
    except (OSError, ValueError, subprocess.SubprocessError):
        matches = False
    baseline = record.get('baseline', rule_signatures(record.get('snapshot', [])))
    baseline_ok = not (Counter(baseline) - Counter(rule_signatures(record.get('snapshot', []))))
    return {'managed': True, 'verified': matches, 'baseline_ok': baseline_ok, 'table': table, 'source': record.get('source'),
            'interface': record.get('interface'), 'egress': record.get('egress')}


def change(state, cfg, mode, action, source=None, confirmation=None):
    if os.environ.get('NAS_GATEWAY_MANAGEMENT') != '1':
        raise ValueError('Chưa bật NAS_GATEWAY_MANAGEMENT=1')
    state = Path(state)
    if mode != 'active':
        raise ValueError('Chỉ sửa khi agent active')
    import fcntl
    with (state / 'gateway-nft.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = state / JOURNAL
        if action == 'delete':
            if confirmation != 'DELETE':
                raise ValueError('Cần xác nhận DELETE')
            record = nas_install.read_record(path)
            if not record or not status(state).get('verified'):
                raise ValueError('Bảng đã đổi hoặc thiếu nhật ký, cần kiểm tra thủ công')
            table = record['table']
            nft(['-f', '-'], f'delete table ip {table}\n')
            path.unlink()
            return
        if action != 'install' or confirmation != 'INSTALL':
            raise ValueError('Cần xác nhận INSTALL')
        if path.exists():
            raise ValueError('Đã có nhật ký gateway, hãy kiểm tra trước')
        egress = prerequisites(cfg, state)
        if external_review()['review_required']:
            raise ValueError('Có firewall khác hoặc không đọc được legacy. Cần kiểm tra thủ công trước khi cài.')
        table = 'wgagent_' + uuid.uuid4().hex
        script = spec(cfg, egress, source, table)
        verify_forward_route(cfg, source, egress)
        nft(['-c', '-f', '-'], script)
        record = {'version': 1, 'table': table, 'source': source,
                  'interface': cfg['interface'], 'egress': egress}
        write(path, record)
        try:
            nft(['-f', '-'], script)
        except (OSError, subprocess.SubprocessError):
            # nft applies the batch atomically. Preserve the journal on uncertain timeout.
            raise
        record['snapshot'] = snapshot(table)
        record['baseline'] = rule_signatures(record['snapshot'])
        write(path, record)


def page(handler, cfg, state, mode, message=''):
    report = nas_gateway_check.inspect(cfg, state)
    managed = {}
    legacy_ok = any(c['name'] == 'iptables-legacy' and c['ok'] for c in report['checks'])
    basic_ok = all(any(c['name'] == name and c['ok'] for c in report['checks'])
                   for name in ('wireguard_identity', 'ipv4_forward', 'default_egress', 'wireguard_routes'))
    legacy_mode = False
    try:
        managed = status(state)
        ready = False
        review = external_review(managed.get('table'))
        if managed.get('verified') and managed.get('baseline_ok') and not review['review_required']:
            egress = prerequisites(cfg, state, report)
            ready = managed.get('interface') == cfg['interface'] and managed.get('egress') == egress
            if ready:
                verify_forward_route(cfg, managed['source'], egress)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        if not managed:
            managed = {'error': type(exc).__name__}
        review = {'error': type(exc).__name__,
                  'message': 'Không đọc được nft/legacy để xác nhận bảng agent.'}
        ready = False
        legacy_mode = legacy_ok and not any(c['name'] == 'iptables-nft' and c['ok']
                                             for c in report['checks'])
        if legacy_mode:
            review = {'backend': 'iptables legacy', 'message':
                      'Đọc được firewall hiện có. Policy riêng của DSM cần đối chiếu đường đi thực tế.'}
    rows = ''.join('<tr><td>%s</td><td>%s</td><td>%s</td></tr>' % (
        escape(c['name']), ('Đã đọc · có policy riêng' if c['name'] == 'policy_rules'
            and c['ok'] and c['detail'].get('review_required') else
            'Không dùng / không hỗ trợ' if c['name'] == 'iptables-nft' and legacy_ok and not c['ok'] else
            '✓' if c['ok'] else 'Cần kiểm tra'),
        escape(str(c['detail']))) for c in report['checks'])
    enabled = mode == 'active' and os.environ.get('NAS_GATEWAY_MANAGEMENT') == '1'
    banner = ('<p class="pass">✓ Đã kiểm tra bảng agent và điều kiện cơ bản</p>' if ready else
              '<p>Chưa xác minh được cấu hình gateway do agent quản lý.</p>')
    if legacy_mode and basic_ok:
        banner = ('<p class="pass">✓ Đã đọc gateway và firewall legacy. Route và forwarding cơ bản đạt.</p>'
                  '<p>DSM có policy riêng. Kiểm tra Internet từ client để xác nhận lưu lượng đầu cuối.</p>')
    controls = '<p>Bật NAS_GATEWAY_MANAGEMENT=1 khi muốn quản lý bảng riêng.</p>'
    if enabled:
        if managed.get('managed'):
            controls = ('<form method="post" action="/gateway"><input type="hidden" name="csrf" value="' + CSRF +
                        '"><input type="hidden" name="action" value="delete"><label>Nhập DELETE '
                        '<input name="confirm" required></label><button>Xóa bảng agent</button></form>')
        elif not managed.get('error'):
            controls = ('<form method="post" action="/gateway"><input type="hidden" name="csrf" value="' + CSRF +
                        '"><input type="hidden" name="action" value="install"><label>CIDR client '
                        '<input name="source" placeholder="100.100.100.0/24" required></label> '
                        '<label>Nhập INSTALL <input name="confirm" required></label> '
                        '<button>Cài bảng forward và NAT riêng</button></form>')
    if legacy_mode:
        controls = '<p>Đang dùng legacy. Trang này chỉ đọc firewall legacy; không cần cài bảng nft khi Internet đang hoạt động.</p>'
    from nas_forward_audit import checklist
    compact_rows, evidence = checklist(report)
    refused = wg_tunnel.refused(store.ROOT, cfg['interface'])
    body = ('''<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Internet và firewall</title><style>body{font:15px system-ui;background:#0b1220;color:#e4eaf4;max-width:850px;margin:16px auto;padding:12px}
    td{padding:8px;border-bottom:1px solid #304057;overflow-wrap:anywhere}table{width:100%;border-collapse:collapse}
    button,input{font:inherit;padding:7px;border-radius:6px}.pass{color:#6ee7a0}.review{color:#fbbf24}
    details{margin:12px 0;padding:10px;background:#18263a;border-radius:8px}summary{cursor:pointer}pre{white-space:pre-wrap;overflow-wrap:anywhere}
    h1{font-size:22px;margin:8px 0}p{color:#bac7da}
    a{color:#91c5ff}</style><h1>Internet và firewall</h1><p>Đường đi của thiết bị qua NAS ra Internet.</p>
    <form method="get" action="/gateway"><button>Kiểm tra lại</button></form>'''
    + ('<p class="review"><b>Tường lửa của NAS đang chặn dải ' + escape(refused['network']) + '.</b> Cho phép dải này trong DSM. Hướng dẫn từng bước ở trang Tất cả interface.</p>' if refused else '')
    + '<p role="status">' + escape(message) + '</p><table>' + compact_rows + '</table>'
    + '<details><summary>Chi tiết route và firewall</summary><pre>' + evidence + '</pre></details>'
    + '<p>✓ Đã đối chiếu · • Cần xem xét. Rule liên quan cần kiểm tra thứ tự và policy. Thử Internet từ client để xác nhận đầu cuối.</p>'
    + '<p><a href="/gateway/rules">Xem từng rule của interface (nâng cao)</a></p>'
    + '<details><summary>Quản lý bảng riêng (nâng cao)</summary><pre>' + escape(str(managed)) + '</pre>'
    + '<p>' + escape(str(review)) + '</p>' + controls + '</details></html>').encode()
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
        form = parse_qs(handler.rfile.read(size).decode(), strict_parsing=True, max_num_fields=4)
        if not hmac.compare_digest(form.get('csrf', [''])[0], CSRF):
            return respond(handler, 403, b'Forbidden', 'text/plain')
        change(state, cfg, mode, form.get('action', [''])[0], form.get('source', [None])[0],
               form.get('confirm', [''])[0])
        suite.tell('sửa rule Internet và firewall', ' · '.join(form.get(k, [''])[0][:80] for k in ('action', 'source') if form.get(k)))
    except ValueError as exc:
        suite.tell('sửa rule Internet và firewall', '', exc)
        return page(handler, cfg, state, mode, str(exc))
    except (OSError, subprocess.SubprocessError):
        suite.tell('sửa rule Internet và firewall', '', 'lệnh thất bại')
        return page(handler, cfg, state, mode, 'Lệnh thất bại. Kiểm tra nhật ký bảng trước khi thử lại.')
    handler.send_response(303)
    handler.send_header('Location', '/gateway')
    handler.send_header('Content-Length', '0')
    handler.end_headers()
