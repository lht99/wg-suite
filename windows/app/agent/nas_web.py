"""Paths and streaming transport for the manager's private interface listeners."""
import http.client
import ipaddress
import json
import os
import re
import select
import socket
import ssl
import threading
from urllib.parse import quote, unquote, urlsplit

LOOPBACK = '127.0.0.1'
MARK = '__WEB_BASE__'
HOP = {'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
       'te', 'trailer', 'transfer-encoding', 'upgrade'}


def authority(value):
    """Parse a Host or Origin authority without accepting userinfo or URLs."""
    if not isinstance(value, str) or not value or re.search(r'[\s/@?#,\\]', value):
        return None
    try:
        parsed = urlsplit('//' + value)
        host, port = parsed.hostname, parsed.port
        if not host or parsed.username or parsed.password or value.endswith(':'):
            return None
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            if not re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?', host):
                return None
            if any(not label or len(label) > 63 or label.startswith('-') or label.endswith('-')
                   for label in host.split('.')):
                return None
            host = host.lower()
        return host, port
    except ValueError:
        return None


def setting(name, default=''):
    return os.environ.get('NAS_' + name, os.environ.get(name, default))


def trusted_proxy(address):
    try:
        peer = ipaddress.ip_address(address)
    except ValueError:
        return False
    for item in re.split(r'[\s,;]+', setting('WEB_TRUSTED_PROXIES', '127.0.0.1/32,::1/128')):
        try:
            if item and peer in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False


def visitor(handler):
    """Use a proxy-provided client address only from the configured proxy."""
    source = handler.client_address[0]
    if trusted_proxy(source):
        try:
            return str(ipaddress.ip_address(handler.headers.get('Cf-Connecting-Ip', '')))
        except ValueError:
            pass
    return source


def scheme(handler):
    if isinstance(handler.connection, ssl.SSLSocket):
        return 'https'
    forwarded = handler.headers.get_all('X-Forwarded-Proto', [])
    if trusted_proxy(handler.client_address[0]) and len(forwarded) == 1 and forwarded[0] in ('http', 'https'):
        return forwarded[0]
    return 'http'


def host_allowed(handler):
    values = handler.headers.get_all('Host', [])
    parsed = authority(values[0]) if len(values) == 1 else None
    if not parsed:
        return False
    host, _ = parsed
    configured = re.split(r'[\s,;]+', setting('WEB_HOSTS'))
    if any((entry := authority(item)) and entry[0] == host for item in configured if item):
        return True
    # Published container ports may have a different local socket address.
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return host == 'localhost' and ipaddress.ip_address(handler.client_address[0]).is_loopback


def origin_allowed(handler):
    if handler.headers.get('Sec-Fetch-Site', '').lower() == 'cross-site':
        return False
    origins = handler.headers.get_all('Origin', [])
    if not origins:
        return True  # Existing CSRF tokens and custom headers still protect non-browser requests.
    if len(origins) != 1:
        return False
    try:
        origin = urlsplit(origins[0])
        actual = authority(origin.netloc)
        expected = authority(handler.headers.get('Host', ''))
        protocol = scheme(handler)
        if origin.scheme != protocol or origin.path or origin.query or origin.fragment or not actual or not expected:
            return False
        default = 443 if protocol == 'https' else 80
        return (actual[0], actual[1] or default) == (expected[0], expected[1] or default)
    except ValueError:
        return False


def shared_login(headers, session, trusted):
    """Only a valid manager cookie may authorize a managed interface."""
    import store
    valid = store.session_ok(headers.get('Cookie', ''), session)
    if 'Authorization' in headers:
        del headers['Authorization']
    if valid:
        headers['Authorization'] = trusted
    return trusted


def session_headers(handler, name, value=None):
    """Expire the old root cookie without accepting it as a session."""
    secure = '; Secure' if scheme(handler) == 'https' else ''
    current = '%s=%s; Path=/agent; HttpOnly; SameSite=Strict%s' % (name, value or '', secure)
    if value is None:
        current += '; Max-Age=0'
    return [('Set-Cookie', current), ('Set-Cookie', 'nas_agent_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0' + secure)]


def prefix():
    return os.environ.get('NAS_WEB_PREFIX', '').rstrip('/')


def url(path):
    """Build a browser URL for a page owned by this interface."""
    if path == '/guide':
        return path
    return prefix() + path if path.startswith('/') and not path.startswith('//') else path


def expand(body):
    """Fill the explicit URL slots in our HTML templates."""
    return body.replace(MARK.encode(), prefix().encode())


def interface_path(name):
    return '/agent/i/' + quote(name, safe='') + '/'


def target(raw, managed):
    """Resolve a canonical interface path using only the manager's registry."""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    if parts.scheme or parts.netloc or not parts.path.startswith('/agent/i/'):
        return None
    name, slash, rest = parts.path[len('/agent/i/'):].partition('/')
    try:
        decoded = unquote(name, errors='strict')
        tail = unquote(rest, errors='strict')
    except UnicodeError:
        return None
    if (not slash or not decoded or decoded in ('.', '..') or
            any(c in decoded for c in '/\\%') or any(ord(c) < 32 for c in decoded) or
            quote(decoded, safe='') != name or decoded not in managed or
            '\\' in tail or '%' in tail or any(ord(c) < 32 for c in tail) or
            any(p in ('.', '..') for p in tail.split('/')) or tail.startswith('/')):
        return None
    return decoded, '/' + rest + (('?' + parts.query) if parts.query else '')


def manager_path(raw):
    """Translate only the public manager namespace to its existing handlers."""
    if raw == '/agent' or raw.startswith('/agent?'):
        return None
    if raw.startswith('/agent/'):
        return raw[len('/agent'):]
    return raw if raw.partition('?')[0] in ('/guide', '/guide.js', '/ready') else None


def announce(server):
    # Report the port only after the child owns the listening socket.
    if prefix():
        if server.server_address[0] != LOOPBACK:
            raise ValueError('Interface listener must use loopback')
        print('NAS_WEB_READY %d' % server.server_address[1], flush=True)


def watch_disconnect(downstream, upstream, done):
    """Stop an idle event stream when its browser has gone away."""
    try:
        while not done.is_set():
            if select.select([downstream], [], [], 0.25)[0]:
                if not downstream.recv(1, socket.MSG_PEEK):
                    upstream.shutdown(socket.SHUT_RDWR)
                    return
                done.wait(0.25)
    except OSError:
        pass


def forward(handler, port, path, body=None):
    """Stream a response, including SSE and binary files, without buffering it."""
    def fail(status, message):
        public = path.partition('?')[0]
        if (public.startswith('/api/') or public.startswith('/settings/')) and hasattr(handler, 'reply'):
            return handler.reply(status, {'error': message})
        return handler.send_error(status, message)
    if handler.headers.get('Transfer-Encoding'):
        return fail(400, 'Yêu cầu truyền dữ liệu không hợp lệ.')
    length = handler.headers.get('Content-Length', '0')
    if not length.isdigit() or int(length) > 2 * 1024 * 1024:
        return fail(413, 'Dữ liệu gửi lên quá lớn.')
    if body is None and int(length):
        body = handler.rfile.read(int(length))
        if len(body) != int(length):
            return fail(400, 'Dữ liệu gửi lên không đầy đủ.')
    blocked = HOP | {'host', 'content-length', 'authorization', 'forwarded', 'x-forwarded-for',
                     'x-forwarded-host', 'x-forwarded-proto', 'x-forwarded-user', 'x-remote-user'} | {
        x.strip().lower() for x in handler.headers.get('Connection', '').split(',')}
    headers = {k: v for k, v in handler.headers.items() if k.lower() not in blocked}
    if handler.headers.get('Host'):
        headers['Host'] = handler.headers['Host']
    conn = http.client.HTTPConnection(LOOPBACK, port, timeout=90)
    sent = False
    reply = None
    done = threading.Event()
    try:
        conn.request(handler.command, path, body, headers)
        upstream = conn.sock
        reply = conn.getresponse()
        handler.send_response(reply.status)
        blocked = HOP | {'server', 'date'} | {
            x.strip().lower() for x in reply.headers.get('Connection', '').split(',')}
        for key, value in reply.getheaders():
            if key.lower() not in blocked:
                handler.send_header(key, value)
        handler.send_header('Connection', 'close')
        handler.end_headers()
        handler.close_connection = True
        sent = True
        if reply.getheader('Content-Type', '').startswith('text/event-stream'):
            threading.Thread(target=watch_disconnect, args=(handler.connection, upstream, done), daemon=True).start()
        if handler.command != 'HEAD':
            while chunk := reply.read1(16384):
                handler.wfile.write(chunk)
                handler.wfile.flush()
    except (OSError, http.client.HTTPException):
        if not sent:
            fail(502, 'Interface chưa sẵn sàng hoặc không phản hồi.')
    finally:
        done.set()
        if reply is not None:
            reply.close()
        conn.close()


def relay_target(data):
    """Read the routing hint only. The selected child must verify the ticket."""
    import sync_relay_frame
    try:
        ticket, _ = sync_relay_frame.unpack(data)
        body, _ = ticket.rsplit('.', 1)
        _, node, _ = json.loads(body)
        return sync_relay_frame.vpn_address(node)
    except (ValueError, TypeError, UnicodeError):
        return None
