"""Read-only source routing and firewall evidence for the gateway checklist."""
import ipaddress
import json
import shlex
import subprocess


def peer_sources(output, gateway, limit=32):
    """Only use individual IPv4 peer addresses, never probe arbitrary networks."""
    found = set()
    for line in output.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        for value in parts[1].replace(',', ' ').split():
            try:
                net = ipaddress.ip_network(value, strict=False)
                if net.version == 4 and net.prefixlen == 32 and str(net.network_address) != gateway:
                    found.add(str(net.network_address))
            except ValueError:
                continue
    ordered = sorted(found, key=ipaddress.IPv4Address)
    return ordered[:limit], len(ordered) > limit


def rule_evidence(rules, sources, iface, egress):
    """Find candidate legacy rules; chain ordering and other hooks need review."""
    forward, nat = [], []
    for entry in rules:
        try:
            args = shlex.split(entry['rule'])
        except (KeyError, ValueError):
            continue
        def opt(flag):
            return args[args.index(flag) + 1] if flag in args and args.index(flag) + 1 < len(args) else None
        source = opt('-s')
        covers = False
        if source:
            try:
                net = ipaddress.ip_network(source, strict=False)
                covers = any(ipaddress.ip_address(s) in net for s in sources)
            except ValueError:
                pass
        chain = args[1] if len(args) > 1 else ''
        forward_chain = 'FORWARD' in chain.upper() or (
            opt('-i') == iface and chain.upper() not in ('INPUT', 'OUTPUT'))
        if entry['table'] == 'filter' and forward_chain and (opt('-i') == iface or covers):
            forward.append(entry['rule'])
        if entry['table'] == 'nat' and covers and opt('-j') in ('MASQUERADE', 'SNAT'):
            negated = '-o' in args and args.index('-o') > 0 and args[args.index('-o') - 1] == '!'
            nat.append({'rule': entry['rule'], 'egress_matches': not negated and opt('-o') in (None, egress)})
    return forward, nat


def nft_evidence(execute, iface, sources):
    """List relevant nft rules for review without interpreting chain verdicts."""
    try:
        raw = execute(['nft', '-j', 'list', 'ruleset'])
        if len(raw) > 1000000:
            raise ValueError('Ruleset too large')
        objects = json.loads(raw)['nftables']
        networks = [ipaddress.ip_address(s) for s in sources]
        matches = []
        for obj in objects:
            rule = obj.get('rule', {})
            if rule.get('family') not in ('ip', 'inet') or not rule:
                continue
            encoded = json.dumps(rule.get('expr', []), ensure_ascii=False)
            # Include explicit interface matches and exact peer IPs.
            if ('"' + iface + '"') in encoded or any(('"' + str(ip) + '"') in encoded for ip in networks):
                matches.append({k: rule.get(k) for k in ('family', 'table', 'chain', 'handle', 'expr')})
        return {'available': True, 'rules': matches}
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return {'available': False, 'rules': []}


def inspect(cfg, checks, legacy, execute):
    indexed = {c['name']: c for c in checks}
    route = indexed.get('default_egress', {}).get('detail', {})
    egress = route.get('dev') if isinstance(route, dict) and indexed.get('default_egress', {}).get('ok') else None
    iface, gateway = cfg.get('interface'), cfg.get('wg_ip')
    result = {'egress': egress, 'sources': [], 'routes': [], 'truncated': False,
              'forward_candidates': [], 'nat_candidates': [], 'nft': {'available': False, 'rules': []}, 'errors': []}
    if not egress or not iface or egress == iface or not indexed.get('wireguard_identity', {}).get('ok'):
        result['errors'].append('Chưa xác nhận interface và đường ra máy Windows')
        return result
    try:
        sources, truncated = peer_sources(execute(['wg', 'show', iface, 'allowed-ips']), gateway)
        result.update(sources=sources, truncated=truncated)
    except (OSError, ValueError, subprocess.SubprocessError):
        result['errors'].append('Không đọc được AllowedIPs')
        return result
    for source in sources:
        try:
            rows = json.loads(execute(['ip', '-j', '-4', 'route', 'get', '1.1.1.1',
                                       'from', source, 'iif', iface]))
            row = rows[0] if isinstance(rows, list) and len(rows) == 1 else {}
            ok = row.get('dev') == egress and not row.get('multipath') and row.get('type', 'unicast') == 'unicast'
            result['routes'].append({'source': source, 'dev': row.get('dev'),
                                     'gateway': row.get('gateway'), 'matches': ok})
        except (OSError, ValueError, TypeError, subprocess.SubprocessError):
            result['routes'].append({'source': source, 'matches': None})
    result['forward_candidates'], result['nat_candidates'] = rule_evidence(
        legacy.get('rules', []), sources, iface, egress)
    result['nft'] = nft_evidence(execute, iface, sources)
    return result


def checklist(report):
    """Compact presentation. Firewall candidates alone never prove connectivity."""
    from html import escape
    audit = report['forward_audit']
    checks = {c['name']: c for c in report['checks']}
    routes = audit['routes']
    route_ok = (bool(routes) and not audit['truncated'] and not audit['errors']
                and all(r['matches'] is True for r in routes))
    def state(ok):
        return '✓' if ok else '•'
    items = [
        (state(checks['wireguard_identity']['ok']), 'WireGuard', report['interface'] or '—'),
        (state(checks['ipv4_forward']['ok']), 'IPv4 forwarding', str(checks['ipv4_forward']['detail'])),
        (state(bool(audit['egress'])), 'Đường ra máy Windows', audit['egress'] or 'Chưa xác định'),
        (state(route_ok), 'Route theo IP peer', '%s/%s qua %s' % (
            sum(r['matches'] is True for r in routes), len(routes), audit['egress'] or '—')
            + (' · giới hạn 32 peer' if audit['truncated'] else '')),
        ('•', 'Firewall / NAT', '%s filter · %s NAT legacy · %s lệch egress · nft %s' % (
            len(audit['forward_candidates']), len(audit['nat_candidates']),
            sum(not r['egress_matches'] for r in audit['nat_candidates']),
            len(audit.get('nft', {}).get('rules', [])) if audit.get('nft', {}).get('available') else 'không đọc')),
    ]
    rows = ''.join('<tr><td class="%s">%s</td><td>%s</td><td>%s</td></tr>' % (
        'pass' if mark == '✓' else 'review', mark, escape(label), escape(detail))
        for mark, label, detail in items)
    details = {'route_by_peer': routes, 'errors': audit['errors'],
               'forward_candidates': audit['forward_candidates'],
               'nat_candidates': audit['nat_candidates'], 'legacy_errors': report['legacy']['errors'],
               'nft': audit.get('nft'), 'route_destination': '1.1.1.1',
               'checks': report['checks']}
    return (rows, escape(json.dumps(details, ensure_ascii=False, indent=2)))
