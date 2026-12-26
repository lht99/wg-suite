"""Hand this version to an agent, in signed parts.

Every answer is authenticated with the session key and tied to the question, so nobody between the two
machines can put another program in its place.
"""
import base64
import hashlib
import hmac
import json
import threading

from modules.agent_wait import ERROR, session_of
import release
from version import VERSION
import windows_package

PART = 192 * 1024
MAKERS = {'windows': windows_package.build, 'suite': release.own}
_MADE, _LOCK = {}, threading.Lock()


def package(kind):
    with _LOCK:  # The files of an image do not change while it runs.
        if kind not in _MADE:
            content = MAKERS[kind]()
            _MADE[kind] = content, hashlib.sha256(content).hexdigest()
        return _MADE[kind]


def seal(key, nonce, answer):
    text = json.dumps({'protocol': 'agent-update-v1', 'request_nonce': nonce, 'response': answer}, sort_keys=True, separators=(',', ':'))
    return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()


def agent_update(req):
    key = session_of(req, 'update')
    if key is None:
        return ERROR
    kind, offset = req.get('package'), req.get('offset')
    if kind not in MAKERS or type(offset) is not int or offset < 0:
        return {'status': 'error', 'message': 'invalid request'}
    try:
        content, digest = package(kind)
    except (OSError, ValueError):
        return {'status': 'error', 'message': 'package unavailable'}
    answer = {'version': VERSION, 'size': len(content), 'sha256': digest, 'offset': offset,
              'data': base64.b64encode(content[offset:offset + PART]).decode()}
    return {'status': 'ok', **answer, 'mac': seal(key, req['nonce'], answer)}
