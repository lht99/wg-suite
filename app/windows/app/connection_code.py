"""One line that carries everything an agent needs: address, port and registration key."""
import base64
import json

PREFIX = 'WGS1.'


def encode(host, port, key):
    data = json.dumps([host, port, key], separators=(',', ':')).encode()
    return PREFIX + base64.urlsafe_b64encode(data).decode().rstrip('=')


def decode(text):
    """(host, port, key), or ValueError. The values are checked again by the form."""
    text = ''.join(text.split())
    if not text.startswith(PREFIX) or len(text) > 2000:
        raise ValueError('not a connection code')
    body = text[len(PREFIX):]
    host, port, key = json.loads(base64.b64decode(body + '=' * (-len(body) % 4), altchars=b'-_', validate=True))
    if not isinstance(host, str) or type(port) is not int or not isinstance(key, str):
        raise ValueError('not a connection code')
    return host, port, key
