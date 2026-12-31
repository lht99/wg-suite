"""Interpret measured paths without treating silent routers as proven packet loss."""
from collections import Counter, defaultdict
import ipaddress
from math import ceil
from statistics import mean

from route_probe import INTERNET

SLOW = 150
VERY_SLOW = 250


def metrics(result):
    ping = (result or {}).get('ping') or {}
    if 'sent' not in ping or 'received' not in ping or not ping['sent']:
        return {'quality': 'unknown', 'loss': None, 'avg': None}
    loss = round(100 * (ping['sent'] - ping['received']) / ping['sent'])
    times = ping.get('ms') or []
    avg = round(mean(times), 1) if times else None
    quality = ('bad' if loss >= 50 or avg is not None and avg >= VERY_SLOW
               else 'warn' if loss or avg is None or avg >= 80 else 'good')
    return {'quality': quality, 'loss': loss, 'avg': avg}


def hop_marks(result):
    marks = []
    for hop in ((result or {}).get('trace') or {}).get('hops', []):
        times, sent = hop.get('ms') or [], hop.get('sent')
        avg = round(mean(times), 1) if times else None
        loss = round(100 * (sent - len(times)) / sent) if sent else None
        note = ('Không trả lời ICMP' if not hop.get('ip') or not times else
                'Chậm' if avg >= SLOW else 'Thiếu phản hồi' if loss else '')
        quality = ('unknown' if not hop.get('ip') or not times else 'bad' if avg >= VERY_SLOW
                   else 'warn' if avg >= SLOW or loss else 'good')
        marks.append({'hop': hop['hop'], 'quality': quality, 'avg': avg, 'loss': loss, 'note': note})
    return marks


def comparison(current, previous):
    if not current or not previous:
        return None
    a, b = metrics(current), metrics(previous)
    if a['loss'] is None or b['loss'] is None:
        return None
    loss = a['loss'] - b['loss']
    delay = round(a['avg'] - b['avg'], 1) if a['avg'] is not None and b['avg'] is not None else None
    worse = loss > 0 or loss == 0 and delay is not None and delay >= 20
    better = loss < 0 or loss == 0 and delay is not None and delay <= -20
    return {'loss_delta': loss, 'ms_delta': delay, 'trend': 'worse' if worse else 'better' if better else 'same'}


def summary(cells, controller):
    """Summarize completed pairs equally; incident scores only suggest a bottleneck."""
    counts = Counter({'good': 0, 'warn': 0, 'bad': 0})
    devices = Counter({'ok': 0, 'slow': 0, 'lost': 0, 'unknown': 0})
    delays, losses, scores, suspects = [], [], defaultdict(list), set()
    slowest = None
    for cell in cells:
        m = cell['analysis']
        state = cell['state']
        quality = 'bad' if state == 'expired' else m['quality'] if state == 'done' else 'warn'
        counts[quality if quality in counts and quality != 'unknown' else 'warn'] += 1
        devices['unknown' if state != 'done' or m['loss'] is None else
                'lost' if m['loss'] == 100 else 'ok' if quality == 'good' else 'slow'] += 1
        if state != 'done' or m['loss'] is None:
            continue
        losses.append(m['loss'])
        if m['avg'] is not None:
            delays.append(m['avg'])
            if slowest is None or m['avg'] > slowest['ms']:
                slowest = {'source': cell['source'], 'target': cell['target'], 'ms': m['avg']}
        score = max(m['loss'], min((m['avg'] or 0) / VERY_SLOW * 100, 100))
        for machine in {cell['source'], cell['target']} - set(INTERNET):
            machine = 'controller' if machine == controller else machine
            scores[machine].append(score)
            if quality in ('warn', 'bad'):
                suspects.add(machine)
    delays.sort()
    worst = max(suspects, key=lambda k: (mean(scores[k]), len(scores[k]), k)) if suspects else None
    return {'avg': round(mean(delays), 1) if delays else None,
            'p95': delays[ceil(.95 * len(delays)) - 1] if delays else None,
            'loss': round(mean(losses), 1) if losses else None, 'slowest': slowest,
            'counts': dict(counts), 'devices': dict(devices),
            'bottleneck': worst if worst and mean(scores[worst]) > 0 else None}


def paths(cells, controller):
    """Keep observed paths separate from a two-leg estimate."""
    pairs = {(c['source'], c['target']): c for c in cells}

    def leg(source, target, rid):
        c = pairs.get((source, target), {})
        last = c.get('last') or {}
        return c.get('analysis') if c.get('state') == 'done' and last.get('round') == rid else None

    for c in cells:
        if c['state'] != 'done':
            continue
        last = c.get('last') or {}
        result = last.get('result') or {}
        target = 'controller' if c['target'] == controller else c['target']
        via = result.get('route_node')
        m = c['analysis']
        measured = {'ms': m['avg'], 'loss': m['loss'], 'kind': 'measured'}
        paths = {'direct': None, 'via': None}
        if c['source'] == 'controller' or via == target or c['target'] in INTERNET and result.get('route_native'):
            paths['direct'] = measured
        elif via == 'controller':
            paths['via'] = measured
        if (c['source'] != 'controller' and target != 'controller' and not paths['via']
                and (not paths['direct'] or m['loss'] is None or m['loss'] >= 50)):
            a = leg(c['source'], controller, last.get('round'))
            b = leg('controller', c['target'], last.get('round'))
            if a and b:
                loss = None if a['loss'] is None or b['loss'] is None else round(
                    100 * (1 - (1 - a['loss'] / 100) * (1 - b['loss'] / 100)), 1)
                ms = None if a['avg'] is None or b['avg'] is None else round(a['avg'] + b['avg'], 1)
                paths['via'] = {'ms': ms, 'loss': loss, 'kind': 'estimated',
                                'legs': [{'ms': a['avg'], 'loss': a['loss']}, {'ms': b['avg'], 'loss': b['loss']}]}
        m['paths'] = paths


def private_hops(cells, network):
    """Expose VPN hops and one Internet node; never return public hop addresses."""
    for c in cells:
        result = (c.get('last') or {}).get('result') or {}
        trace = result.get('trace') or {}
        shown, previous = [], None
        for hop in trace.get('hops', []):
            ip, times = hop.get('ip'), hop.get('ms') or []
            try:
                vpn = bool(ip and network and ipaddress.ip_address(ip) in network)
            except ValueError:
                vpn = False
            avg = round(mean(times), 1) if times else None
            delta = round(avg - previous[1], 1) if avg is not None and previous and previous[0] + 1 == hop['hop'] else None
            entry = dict(hop, ip=ip if vpn else None, internet=bool(ip and not vpn), avg_ms=avg, delta_ms=delta)
            if entry['internet'] and shown and shown[-1]['internet']:
                shown[-1]['avg_ms'] = avg
                shown[-1]['delta_ms'] = None
            else:
                shown.append(entry)
            previous = (hop['hop'], avg) if avg is not None else None
        if 'hops' in trace:
            trace['hops'] = shown
            ping = result.get('ping') or {}
            if ping.get('sent') and not ping.get('received'):
                last = next((h for h in reversed(shown) if h['ip'] and h['avg_ms'] is not None), None)
                if last:
                    last['last_reply'] = True


def annotate(cells, controller, now, created):
    pairs = {(c['source'], c['target']): c for c in cells}
    def source_id(ip):
        return 'controller' if ip == controller else ip
    def target_id(source):
        return controller if source == 'controller' else source
    for cell in cells:
        last = cell.get('last') or {}
        result = last.get('result') if cell.get('state') == 'done' else None
        m = metrics(result)
        notes = []
        state, src, dst = cell.get('state'), cell['source'], cell['target']
        if state == 'unsupported':
            notes.append('Chưa hỗ trợ Ping mới · cần nâng agent')
        elif state in ('pending', 'expired', 'offline'):
            if state == 'expired' or now - created >= 60:
                notes.append('Agent có thể mất kết nối hoặc chưa trả lời')
        if result:
            via = result.get('route_node')
            direct = source_id(dst)
            if dst not in INTERNET and src != 'controller' and direct != 'controller' and via == 'controller':
                notes.append('Relay qua Controller không tới đích' if m['loss'] == 100 else
                             'Relay qua Controller chậm' if m['quality'] in ('warn', 'bad') else 'Qua Controller')
            if (via == direct and m['loss'] == 100 and
                    (result.get('handshake_age') == -1 or result.get('handshake_age', 0) > 180)):
                notes.append('Punch trực tiếp có thể hỏng')
            reverse = pairs.get((direct, target_id(src)))
            back = ((reverse or {}).get('last') or {})
            if (reverse and reverse.get('state') == 'done' and back.get('round') == last.get('round')
                    and via and (back.get('result') or {}).get('route_node')
                    and src != 'controller' and direct != 'controller'):
                reverse_via = back['result']['route_node']
                if (via == 'controller' and reverse_via == src) or (via == direct and reverse_via == 'controller'):
                    notes.append('Có dấu hiệu đường về lệch')
            if dst in INTERNET and not last.get('exit'):
                notes.append('Chưa xác định nút ra')
        cell['analysis'] = dict(m, notes=notes, hops=hop_marks(result),
                                comparison=comparison(result, cell.get('previous')))
        cell.pop('previous', None)
    return cells
