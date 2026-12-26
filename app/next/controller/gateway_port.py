"""The UDP port of a gateway, chosen here and carried out by its agent."""
import json
import secrets

import peer_issue
import settings
from settings import Invalid
from wgenv import DATA


def reports():
    """{gateway: {'port', 'order', 'problem'}} as agents from version 106 said it."""
    try:
        found = json.loads((DATA / 'controller-agent-acks.json').read_text(encoding='utf-8'))['reports']
        return {ip: r['udp'] for ip, r in found.items() if isinstance(r, dict) and isinstance(r.get('udp'), dict)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def order(ip, key):
    """What the signed list of this gateway carries."""
    try:
        wanted = (settings.read('settings.json') or {}).get('udp_orders', {}).get(key)
    except (OSError, ValueError):
        return {}
    return {'udp': wanted} if wanted else {}


def view(data):
    result, orders = {}, data.get('udp_orders', {})
    said = reports()
    for g in peer_issue.gateways(data):
        report, wanted = said.get(g['wg_ip']), orders.get(g['public_key'])
        if report:
            done = not wanted or report['order'] == wanted['id']
            result[g['wg_ip']] = {'port': report['port'], 'waiting': 0 if done else wanted['port'], 'problem': report['problem'] if wanted and done else ''}
    return {'ports': result}


def choose(data, ip, port):
    """(changed settings, port)"""
    active = peer_issue.gateways(data)
    gateway = next((g for g in active if g['wg_ip'] == ip), None)
    if gateway is None:
        raise Invalid('Gateway này không còn hoạt động. Hãy tải lại trang.')
    if ip not in reports():
        raise Invalid('Agent của máy này chưa hỗ trợ đổi port từ đây, hoặc interface không do agent tạo. Cần bản 106.')
    port = settings.port(port, 'Port UDP')
    keys = {g['public_key'] for g in active}
    kept = {k: v for k, v in data.get('udp_orders', {}).items() if k in keys}
    return dict(data, udp_orders=dict(kept, **{gateway['public_key']: {'id': secrets.token_hex(8), 'port': port}})), port
