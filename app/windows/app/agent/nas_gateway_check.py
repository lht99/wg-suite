"""Read-only gateway diagnostics. Never modifies host networking."""
import ipaddress
import json
from pathlib import Path
import subprocess
import os
import nas_legacy_firewall

import nas_install
import nas_forward_audit


def run(args):
    env = None
    if args[0].startswith('iptables'):
        # Read-only queries in a read-only container need a writable lock file.
        env = dict(os.environ, XTABLES_LOCKFILE='/tmp/wgagent-xtables.lock')
    return subprocess.run(args, capture_output=True, text=True, timeout=5, check=True, env=env).stdout


def inspect(cfg, state, execute=run, forwarding=None):
    checks = []

    def add(name, ok, detail):
        checks.append({'name': name, 'ok': ok, 'detail': detail})

    def ip_json(args):
        result = json.loads(execute(['ip', '-j', '-4'] + args))
        if not isinstance(result, list):
            raise ValueError('Invalid ip output')
        return result

    name, address = cfg.get('interface'), cfg.get('wg_ip')
    try:
        address = str(ipaddress.IPv4Address(address))
        public, addresses = nas_install.inspect_interface(name)
        selection = nas_install.read_record(Path(state) / nas_install.ACTIVE)
        valid = bool(selection and selection.get('interface') == name and
                     selection.get('wg_ip') == address and selection.get('public_key') == public and
                     address in addresses and nas_install.installed(state))
        add('wireguard_identity', valid, {'interface': name, 'ip': address,
            'message': 'Đã xác nhận' if valid else 'Cần chọn và xác nhận interface qua /install'})
    except (ValueError, TypeError, OSError, subprocess.SubprocessError):
        add('wireguard_identity', False, 'Không xác minh được interface/IP đã chọn')

    try:
        value = (Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()
                 if forwarding is None else str(forwarding))
        add('ipv4_forward', value == '1', value)
    except OSError:
        add('ipv4_forward', False, 'Không đọc được ip_forward')

    try:
        routes = ip_json(['route', 'get', '1.1.1.1'])
        route = routes[0] if len(routes) == 1 else {}
        dev = route.get('dev')
        add('default_egress', bool(dev and dev != name and not route.get('multipath')),
            {k: route.get(k) for k in ('dev', 'gateway', 'prefsrc')})
    except (ValueError, TypeError, OSError, subprocess.SubprocessError):
        add('default_egress', False, 'Không đọc được route ra Internet')

    try:
        routes = ip_json(['route', 'show', 'dev', name])
        networks = []
        for route in routes:
            dst = route.get('dst')
            if dst and dst != 'default':
                networks.append(str(ipaddress.IPv4Network(dst, strict=False)))
        owns_ip = any(ipaddress.IPv4Address(address) in ipaddress.IPv4Network(n) for n in networks)
        add('wireguard_routes', owns_ip, networks)
    except (ValueError, TypeError, OSError, subprocess.SubprocessError):
        add('wireguard_routes', False, 'Không đọc được route WireGuard')

    try:
        rules = ip_json(['rule', 'show'])
        add('policy_rules', True, {'count': len(rules), 'rules': rules, 'review_required': any(
            r.get('priority') not in (0, 32766, 32767) for r in rules)})
    except (ValueError, TypeError, OSError, subprocess.SubprocessError):
        add('policy_rules', False, 'Không đọc được policy routing')

    # Report both backends separately. An available backend may differ from DSM's firewall.
    for backend in ('iptables-nft', 'iptables-legacy'):
        try:
            execute([backend, '-w', '3', '-t', 'filter', '-S'])
            execute([backend, '-w', '3', '-t', 'nat', '-S'])
            add(backend, True, 'Đọc được bảng filter và nat')
        except (OSError, subprocess.SubprocessError):
            add(backend, False, 'Không đọc được hoặc backend không có')

    legacy = nas_legacy_firewall.read(execute, name, address)
    add('legacy_inventory', legacy['available'], {'matched': len(legacy['rules']),
        'errors': legacy['errors'], 'message': 'Xem rule tại /gateway/rules'})
    audit = nas_forward_audit.inspect(cfg, checks, legacy, execute)
    return {'interface': name, 'ip': address, 'checks': checks, 'legacy': legacy, 'forward_audit': audit,
            'read_only': True, 'note': 'Chẩn đoán không chứng minh lưu lượng được phép qua firewall.'}


def handle(handler, cfg, state):
    from nas_interfaces import respond
    result = inspect(cfg, state)
    if handler.path == '/api/v1/gateway/check':
        return respond(handler, 200, json.dumps(result).encode(), 'application/json')
    from html import escape
    rows = ''.join('<tr><td>%s</td><td>%s</td><td>%s</td></tr>' % (
        escape(c['name']), 'OK' if c['ok'] else 'Cần kiểm tra',
        escape(str(c['detail']))) for c in result['checks'])
    body = ('''<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Kiểm tra gateway</title><style>body{font:16px system-ui;background:#0b1220;color:#e4eaf4;max-width:900px;margin:24px auto;padding:16px}a{color:#91c5ff}td,th{padding:10px;text-align:left;border-bottom:1px solid #304057;overflow-wrap:anywhere}table{width:100%;border-collapse:collapse}</style>
    <a href="__WEB_BASE__/console">← Trang chính</a><h1>Kiểm tra gateway</h1><p>Chỉ đọc. Không thay đổi route hoặc firewall.</p>
    <table><tr><th>Hạng mục</th><th>Kết quả</th><th>Chi tiết</th></tr>''' + rows +
    '</table><p>Kiểm tra backend firewall DSM và thử lưu lượng thực tế trước khi thay đổi.</p></html>').encode()
    return respond(handler, 200, body, 'text/html; charset=utf-8')
