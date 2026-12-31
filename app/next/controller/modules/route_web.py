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
        return {'round': diag.create_round(form.get('source'))}
    except ValueError as exc:
        raise Invalid(str(exc)) from None


@lru_cache(maxsize=1)
def source_options(bucket):
    return sorted(s for s in diag.inventory() if s != 'controller')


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


def view(form):
    sources = source_options(int(time.time()) // 15)
    source = form.get('source') or (sources[0] if sources else None)
    if source is not None and source not in sources:
        raise Invalid('Máy nguồn không được cấp quyền.')
    data = diag.round_view(source) if source else {'round': None, 'cells': []}
    from modules import sync_relay
    data['sync'] = sync_relay.history()
    data['sources'] = sources
    data['source'] = source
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
    data['summary'] = route_analysis.summary([c for c in data['cells'] if c['source'] == source], controller)
    data['cells'] = [c for c in data['cells'] if c['source'] == source]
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
