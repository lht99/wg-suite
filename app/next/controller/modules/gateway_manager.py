"""Peers that one gateway may use."""
from contextlib import closing
import json

import agent_backup
import agent_password
import gateway_address
import gateway_port
from modules.gateway_db import address_now, db_readonly
import mover
import peer_removal
import settings
import wake


def saved():
    try:
        return settings.read('settings.json') or {}
    except (OSError, ValueError):
        return {}


def sent_through(con, gateway, data):
    """{public key: networks} that devices made here send through this gateway, from their own configuration.
    WireGuard on the gateway does not need them; its page and log show them beside the AllowedIPs."""
    if 'issued_secrets' not in peer_removal.tables(con):
        return {}
    default = address_now(con, data.get('default_gateway', ''))
    result = {}
    for key, text in con.execute('SELECT public_key,settings FROM issued_secrets'):
        kept = json.loads(text)
        chosen = kept.get('gateway')
        if chosen and (default if default and kept.get('follow', True) else chosen) == gateway:
            result[key] = [n for n in kept.get('through', ()) if n not in (chosen + '/32', gateway + '/32')] + ([data['network']] if kept.get('relay') and data.get('network') else [])
    return result


def export_gateway(gateway_ip, *, read_only=True):
    with closing(db_readonly()) as con:
        rows = con.execute("""
            SELECT g.wg_ip, g.public_key, g.endpoint, gp.allowed_ips FROM gateway_peers gp
            JOIN gateways g ON g.wg_ip = gp.client_ip
            JOIN wg_peer_registry wr ON wr.public_key = g.public_key AND wr.wg_ip = g.wg_ip AND wr.active = 1
            WHERE gp.gateway_ip = ? AND gp.enabled = 1 AND gp.client_ip <> gp.gateway_ip
              AND NOT EXISTS (SELECT 1 FROM gateway_peer_denials d
                              WHERE d.gateway_ip = gp.gateway_ip AND d.peer_public_key = g.public_key)
            """, (gateway_ip,)).fetchall()
        names = {}
        if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_api_labels'").fetchone():
            names = dict(con.execute('SELECT public_key,label FROM admin_api_labels'))
        gone = list(peer_removal.removed(con))
        own = con.execute('SELECT public_key FROM gateways WHERE wg_ip=?', (gateway_ip,)).fetchone()
        data = saved()
        through = sent_through(con, gateway_ip, data)
        address = {**gateway_address.order(con, own[0]), **wake.order(con, own[0]), **agent_password.order(con, own[0]), **agent_backup.order(con, own[0])} if own else {}
    from modules.endpoint_discovery import catalog, reports
    report = reports().get(gateway_ip, {})
    capable = bool(own and isinstance(report, dict) and report.get('reporter_key') == own[0]
                   and isinstance(report.get('endpoint_evidence'), dict))
    endpoints = catalog(data) if capable else None
    peers = []
    for ip, key, endpoint, allowed in rows:
        choice = endpoints.select(gateway_ip, ip) if endpoints else {}
        peers.append({'wg_ip': ip, 'public_key': key, 'endpoint': choice.get('endpoint', '') if capable else endpoint,
                      **({'endpoint_source': choice.get('endpoint_source', 'relay')} if capable else {}),
                      'allowed_ips': allowed or ip + '/32', 'label': names.get(key, ''),
                      'through': ','.join(through.get(key, ()))})
    return {'status': 'ok', 'gateway': gateway_ip, 'removed': gone, **agent_password.policy(data, own[0] if own else ''), **(mover.instruction(gateway_ip) or {}), **(gateway_port.order(gateway_ip, own[0]) if own else {}), **address, 'peers': peers}
