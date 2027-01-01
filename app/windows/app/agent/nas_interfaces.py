"""Read-only discovery and statistics for local WireGuard interfaces."""
from datetime import datetime, timedelta, timezone
import json
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from html import escape

from modules.wg_dump import dump
from nas_link_activity import Bidirectional
from flow import link_recent
import nas_traffic_view


def valid_name(name):
    return (isinstance(name, str) and 0 < len(name) <= 15 and not name.startswith('-')
            and all(c.isascii() and (c.isalnum() or c in '_.-') for c in name))


class InterfaceReader:
    def __init__(self, discover=None, read=dump, clock=time.monotonic, wall=time.time):
        self.discover = discover or self._discover
        self.read, self.clock, self.wall = read, clock, wall
        self.lock = threading.Lock()
        self.cache = {}
        self.activity = {}
        self.links = {}
        self.names = ()
        self.discovered_at = None

    @staticmethod
    def _discover():
        return subprocess.run(['wg', 'show', 'interfaces'], check=True, capture_output=True,
                              text=True, timeout=5).stdout.split()

    def _names(self):
        now = self.clock()
        if self.discovered_at is None or not 0 <= now - self.discovered_at < 5:
            names = tuple(sorted({n for n in self.discover() if valid_name(n)}))
            self.names = names
            self.discovered_at = now
            self.cache = {n: v for n, v in self.cache.items() if n in names}
            self.activity = {n: v for n, v in self.activity.items() if n in names}
            self.links = {n: v for n, v in self.links.items() if n in names}
        return self.names

    def interfaces(self):
        with self.lock:
            return list(self._names())

    def peers(self, name):
        with self.lock:
            if not valid_name(name) or name not in self._names():
                raise KeyError('unknown interface')
            now = self.clock()
            cached = self.cache.get(name)
            if cached and 0 <= now - cached[0] < 2:
                return cached[1]
            current = self.read(name)
            link = self.links.setdefault(name, Bidirectional())
            online_keys = link.sample(current, now)
            previous = self.activity.get(name, {})
            gap = now - cached[0] if cached and 0 < now - cached[0] <= 30 else 0
            observed = {}
            rows = []
            stamp = int(self.wall())
            for key, p in current.items():
                counters = (p['transfer_rx'], p['transfer_tx'])
                old = previous.get(key)
                last = 0
                if old and all(a >= b for a, b in zip(counters, old[0])):
                    last = stamp if counters != old[0] else old[1]
                observed[key] = (counters, last)
                handshake = p['latest_handshake']
                steady = gap and old and all(a >= b for a, b in zip(counters, old[0]))
                rows.append({'public_key': key, 'allowed_ips': p['allowed_ips'],
                             'endpoint': p['endpoint'], 'handshake': handshake, 'keepalive': p.get('persistent_keepalive'),
                             'rx': counters[0], 'tx': counters[1], **({'rx_bps': (counters[0] - old[0][0]) / gap, 'tx_bps': (counters[1] - old[0][1]) / gap} if steady else {}), 'activity': last,
                             'online_estimate': key in online_keys,
                             'connected_estimate': link_recent(stamp, handshake) or link_recent(now, link.activity.get(key))})
            result = {'interface': name, 'sampled_at': stamp, 'peers': rows}
            self.activity[name] = observed
            self.cache[name] = (now, result)
            return result


READER = InterfaceReader()


def respond(handler, code, body, content_type):
    if content_type.startswith('text/html'):
        import nas_web
        body = nas_web.expand(body)
    handler.send_response(code)
    handler.send_header('Content-Type', content_type)
    handler.send_header('Cache-Control', 'no-store')
    handler.send_header('X-Content-Type-Options', 'nosniff')
    handler.send_header('X-Frame-Options', 'SAMEORIGIN')
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def handle(handler):
    """Called only after the runner has authenticated the request."""
    url = urlsplit(handler.path)
    try:
        query = parse_qs(url.query, keep_blank_values=True, max_num_fields=4)
        if set(query) - {'interface'} or len(query.get('interface', [])) > 1:
            raise ValueError('invalid query')
        names = READER.interfaces()
        name = query.get('interface', [None])[0]
        if url.path == '/api/v1/interfaces':
            data = {'interfaces': names}
        elif url.path == '/api/v1/peers':
            if not name:
                return respond(handler, 400, b'{"error":"interface required"}', 'application/json')
            data = READER.peers(name)
        elif url.path == '/console/peers':  # The same table as the overview, for another interface.
            table = nas_traffic_view.render(nas_traffic_view.plain(READER.peers(name)['peers']))
            return respond(handler, 200, table.encode(), 'text/html; charset=utf-8')
        else:
            selected = name or (names[0] if names else None)
            data = READER.peers(selected) if selected else {'peers': []}
            return respond(handler, 200, render(names, selected, data), 'text/html; charset=utf-8')
        return respond(handler, 200, json.dumps(data).encode(), 'application/json')
    except KeyError:
        return respond(handler, 404, b'{"error":"unknown interface"}', 'application/json')
    except ValueError:
        return respond(handler, 400, b'{"error":"invalid request"}', 'application/json')
    except (OSError, subprocess.SubprocessError):
        return respond(handler, 503, b'{"error":"wireguard unavailable"}', 'application/json')


def render(names, selected, data):
    def date(value):
        if not value:
            return 'Chưa có'
        try:
            return datetime.fromtimestamp(value, timezone(timedelta(hours=7), 'GMT+7')).strftime('%Y-%m-%d %H:%M GMT+7')
        except (ValueError, OverflowError, OSError, TypeError):
            return 'Không rõ'

    links = ''.join('<a class="%s" href="__WEB_BASE__/interfaces?%s">%s</a> ' % (
        'selected' if n == selected else '', escape(urlencode({'interface': n}), quote=True), escape(n)) for n in names)
    rows = []
    for p in data['peers']:
        rows.append('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s / %s</td></tr>' % tuple(
            escape(str(v)) for v in (p['public_key'][:12] + '…', p['allowed_ips'], p['endpoint'],
                ('Handshake gần đây' if p['connected_estimate'] else 'Handshake cũ') +
                (' · RX/TX' if p['online_estimate'] else ' · im lặng'),
                date(p['handshake']), p['rx'], p['tx'])))
    return ('''<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="2"><title>WireGuard interfaces</title><style>
body{font:15px system-ui;background:#0b1220;color:#e4eaf4;margin:0 auto;max-width:1100px;padding:18px}
a{color:#91c5ff}nav a{display:inline-block;padding:8px 12px;background:#18263a;border-radius:8px;margin:3px}
nav .selected{background:#12664f;color:white}.scroll{overflow:auto}table{border-collapse:collapse;width:100%}
td,th{text-align:left;padding:10px;border-bottom:1px solid #304057;overflow-wrap:anywhere}th{color:#aab9ce}
</style></head><body><h1>WireGuard interfaces</h1><nav>'''
        + links + '</nav><h2>' + escape(selected or 'Không có interface') + '</h2><div class="scroll"><table>'
        + '<thead><tr><th>Peer</th><th>AllowedIPs</th><th>Endpoint</th><th>Trạng thái</th><th>Handshake</th><th>RX / TX (B)</th></tr></thead><tbody>'
        + ''.join(rows) + '</tbody></table></div><p>Đèn kết nối xanh khi có bắt tay hoặc dữ liệu hai chiều trong 45 giây gần nhất. RX/TX hiển thị hoạt động hai chiều trong kỳ lấy mẫu.</p></body></html>').encode()
