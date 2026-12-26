"""Authenticated agent management API. Actions are explicitly allowlisted."""
import hmac
import json
from urllib.parse import parse_qs, urlsplit

from nas_console import CSRF
import suite
from nas_traffic_view import comparison


def respond(handler, code, data):
    body = json.dumps(data, ensure_ascii=False).encode('utf-8')
    handler.send_response(code)
    handler.send_header('Content-Type', 'application/json; charset=utf-8')
    handler.send_header('Cache-Control', 'no-store')
    handler.send_header('X-Content-Type-Options', 'nosniff')
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def authorized(handler, expected):
    return hmac.compare_digest(handler.headers.get('Authorization', ''), expected)


def debug_rows(peers):
    if not isinstance(peers, list):
        return []
    rows = []
    for peer in peers:
        rows.append({k: peer.get(k) for k in ('key', 'public_key', 'allowed_ips', 'controller', 'wireguard', 'saved')}
                    | {'name': 'Controller (VPS)' if peer.get('is_controller') else peer.get('name') or peer.get('ip'), 'comparison': comparison(peer)})
    return rows


def get(handler, expected, snapshot, paused, mode):
    if not authorized(handler, expected):
        return respond(handler, 401, {'error': 'unauthorized'})
    url = urlsplit(handler.path)
    if url.path not in ('/api/v1/agent/status', '/api/v1/agent/debug', '/api/v1/agent/check',
                        '/api/v1/agent/logs', '/api/v1/agent/help'):
        return respond(handler, 404, {'error': 'not found'})
    try:
        query = parse_qs(url.query, keep_blank_values=True, max_num_fields=2)
        if set(query) - ({'limit'} if url.path.endswith('/logs') else set()):
            raise ValueError()
        values = query.get('limit', ['20'])
        if len(values) != 1:
            raise ValueError()
        limit = int(values[0])
        if not 1 <= limit <= 100:
            raise ValueError()
    except ValueError:
        return respond(handler, 400, {'error': 'invalid query'})
    if url.path.endswith('/help'):
        return respond(handler, 200, {'get': ['status', 'debug', 'check', 'logs?limit=20', 'help'],
                                      'post_control_actions': ['start', 'stop', 'restart'],
                                      'control_path': '/api/v1/agent/control', 'csrf_token': CSRF})
    state, peers, events = snapshot()
    if url.path.endswith('/logs'):
        return respond(handler, 200, {'events': list(events)[-limit:][::-1]})
    if url.path.endswith(('/debug', '/check')):
        return respond(handler, 200, {'peers': debug_rows(peers), 'available': isinstance(peers, list)})
    return respond(handler, 200, {'mode': mode, 'paused': paused(), 'state': state, 'peers': peers})


def post(handler, expected, control, mode):
    if not authorized(handler, expected):
        return respond(handler, 401, {'error': 'unauthorized'})
    if handler.path != '/api/v1/agent/control':
        return respond(handler, 404, {'error': 'not found'})
    origin = handler.headers.get('Origin')
    if origin:
        parsed = urlsplit(origin)
        if parsed.scheme not in ('http', 'https') or parsed.netloc != handler.headers.get('Host'):
            return respond(handler, 403, {'error': 'origin rejected'})
    if not hmac.compare_digest(handler.headers.get('X-CSRF-Token', ''), CSRF):
        return respond(handler, 403, {'error': 'csrf rejected'})
    if handler.headers.get('Content-Type', '').split(';')[0] != 'application/json':
        return respond(handler, 415, {'error': 'JSON required'})
    if mode != 'active':
        return respond(handler, 403, {'error': 'active mode required'})
    try:
        size = int(handler.headers.get('Content-Length', '0'))
        if not 0 < size <= 1024:
            raise ValueError('invalid size')
        data = json.loads(handler.rfile.read(size))
        if not isinstance(data, dict) or set(data) != {'action'}:
            raise ValueError('invalid body')
        action = {'start': 'resume', 'stop': 'pause', 'restart': 'restart', 'update': 'update', 'run': 'run', 'image': 'image'}.get(data['action'])
        if not action:
            raise ValueError('invalid action')
        control(action)
    except (ValueError, TypeError, UnicodeError, OSError) as exc:
        suite.tell('điều khiển đồng bộ', '', exc)
        return respond(handler, 400, {'error': str(exc)})
    return respond(handler, 200, {'status': 'accepted', 'action': data['action']})
