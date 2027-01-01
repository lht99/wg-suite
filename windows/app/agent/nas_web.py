"""Paths and streaming transport for the manager's private interface listeners."""
import http.client
import json
import os
import select
import socket
import threading
from urllib.parse import quote, unquote, urlsplit

LOOPBACK = '127.0.0.1'
MARK = '__WEB_BASE__'
HOP = {'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
       'te', 'trailer', 'transfer-encoding', 'upgrade'}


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
    if handler.headers.get('Transfer-Encoding'):
        return handler.send_error(400)
    length = handler.headers.get('Content-Length', '0')
    if not length.isdigit() or int(length) > 2 * 1024 * 1024:
        return handler.send_error(413)
    if body is None and int(length):
        body = handler.rfile.read(int(length))
        if len(body) != int(length):
            return handler.send_error(400)
    blocked = HOP | {'host', 'content-length'} | {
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
            handler.send_error(502, 'Interface unavailable')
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
