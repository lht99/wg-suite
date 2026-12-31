"""Admin views of route rounds. Public keys never leave this module."""
from contextlib import closing
from functools import lru_cache
import time
import subprocess

from modules import route_diagnostics as diag, route_analysis
from modules.gateway_db import db_readonly
from route_probe import INTERNET
from settings import Invalid


def create(form):
    try:
        source = form.get('source', 'all')
        if source == 'all':
            return {'round': diag.create_round(ping_only=True)}
        permissions = diag.inventory()
        if source not in permissions:
            raise ValueError('Máy nguồn không được cấp quyền.')
        targets = permissions[source]
        pairs = {(source, target) for target in targets}
        # Measure both legs independently when a direct path is unhealthy.
        if source != 'controller':
            pairs.update(('controller', target) for target in targets if target in permissions['controller'])
        return {'round': diag.create_round(pairs, permissions=permissions, fallback_source=source, ping_only=True)}
    except ValueError as exc:
        raise Invalid(str(exc)) from None


@lru_cache(maxsize=1)
def source_options(bucket):
    return sorted(diag.inventory(), key=lambda s: (s != 'controller', s))


@lru_cache(maxsize=4)
def controller_key(interface, minute):
    import peer_issue
    import settings
    return peer_issue.server(settings.read('settings.json'))['public_key']


def names(needed=()):
    import peer_issue
    import settings
    from modules.agent_registration import _controller_wg_ip
    controller = _controller_wg_ip()
    labels, keys = {'controller': 'Controller'}, {}
    if controller:
        labels[controller] = 'Controller'
    with closing(db_readonly()) as con:
        for ip, key in con.execute('SELECT wg_ip,public_key FROM gateways'):
            keys[key] = ip
        for row in peer_issue.rows(con):
            keys[row['public_key']] = row['wg_ip']
        if con.execute("SELECT 1 FROM sqlite_master WHERE name='admin_api_labels'").fetchone():
            for ip, label in con.execute('SELECT wg_ip,label FROM admin_api_labels'):
                labels[ip] = label
    if any(key not in keys for key in needed):
        try:
            key = controller_key(settings.read('settings.json')['interface'], int(time.time()) // 60)
            if controller:
                keys[key] = controller
        except (Invalid, OSError, subprocess.SubprocessError, KeyError, TypeError):
            pass
    return labels, keys


def view(_form):
    data = diag.matrix()
    from modules import sync_relay
    data['sync'] = sync_relay.history()
    data['sources'] = source_options(int(time.time()) // 15)
    needed = {key for c in data['cells'] if c.get('last')
              for key in (c['last']['result'].get('exit_peer'), c['last']['result'].get('route_peer')) if key}
    labels, keys = names(needed)
    from modules.agent_registration import _controller_wg_ip
    controller = _controller_wg_ip()
    data['controller'] = controller
    by_pair = {(c['source'], c['target']): c.get('last') for c in data['cells']}
    exits = [exit_node(c, by_pair, keys, labels, controller) for c in data['cells']]
    for cell, exit_info in zip(data['cells'], exits):
        last = cell.get('last')
        if not last:
            continue
        result = last['result']
        result.pop('exit_peer', None)
        peer = keys.get(result.pop('route_peer', None))
        if peer:
            result['route_node'] = 'controller' if peer == controller else peer
        last['exit'] = exit_info
    route_analysis.annotate(data['cells'], controller, int(time.time()), (data.get('round') or {}).get('created', 0))
    route_analysis.paths(data['cells'], controller)
    import ipaddress
    import settings
    try:
        network = ipaddress.ip_interface(settings.read('settings.json')['address']).network
    except (KeyError, TypeError, ValueError, OSError):
        network = None
    route_analysis.private_hops(data['cells'], network)
    data['source_summaries'] = {s: route_analysis.summary([c for c in data['cells'] if c['source'] == s], controller)
                                for s in data['sources']}
    data['summary'] = route_analysis.summary(data['cells'], controller)
    data['names'] = labels
    return data


def exit_node(cell, by_pair, keys, labels, controller):
    """Follow measured WireGuard hops in one round. Unknown links stay unknown."""
    if cell['target'] not in INTERNET or not cell.get('last'):
        return None
    source, target, last = cell['source'], cell['target'], cell['last']
    seen, round_id = set(), last.get('round')
    while source not in seen and len(seen) < 16 and round_id:
        seen.add(source)
        current = by_pair.get((source, target))
        if not current or current.get('round') != round_id:
            return None
        result = current['result']
        if not result.get('ping', {}).get('received'):
            return None
        if result.get('exit_native'):
            return {'id': source, 'name': labels.get(source) or source}
        peer = keys.get(result.get('exit_peer'))
        if not peer:
            return None
        source = 'controller' if peer == controller else peer
    return None
