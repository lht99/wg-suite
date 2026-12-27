"""Tell an agent at once that its peer list changed.

The agent keeps one request open; it is answered when the list differs from the version the agent
knows, or after HOLD seconds. The answer is only a hint: the agent then asks for the signed list as
always, so a wrong hint can cost one extra request and nothing else.
"""
import hashlib
import hmac
import json
import os
import time

from modules.agent_registration import _SESSIONS, _claim_nonce, session_key, sign_request
from modules.gateway_manager import export_gateway

HOLD, STEP = 20, 0.25
ERROR = {'status': 'error', 'message': 'session expired or invalid'}


def version(gateway):
    export = export_gateway(gateway)
    peers = sorted(export['peers'], key=lambda p: p['wg_ip'])
    return hashlib.sha256(json.dumps([peers, sorted(export['removed']), export.get('move'), export.get('udp'), export.get('address')], sort_keys=True).encode()).hexdigest()[:32]


def session_of(req, purpose):
    """The session key of a correctly signed, fresh request, or None."""
    secret, token, gateway = os.environ.get('WG_AGENT_REGISTRATION_KEY', ''), req.get('session_id'), req.get('gateway_ip')
    session, now = _SESSIONS.get(token) if isinstance(token, str) else None, int(time.time())
    if len(secret) < 32 or not session or session[0] != gateway or session[2] <= now:
        return None
    signature, stamp, nonce = req.get('signature'), req.get('timestamp'), req.get('nonce')
    key = session_key(secret, token)
    if not isinstance(signature, str) or not hmac.compare_digest(signature, sign_request(req, key)):
        return None
    if type(stamp) is not int or abs(now - stamp) > 60 or not isinstance(nonce, str) or len(nonce) != 32:
        return None
    try:
        _claim_nonce(purpose + ':' + token + ':' + nonce, now)
    except ValueError:
        return None
    return key


def agent_wait(req, sleep=time.sleep, clock=time.monotonic):
    if session_of(req, 'wait') is None:
        return ERROR
    gateway = req['gateway_ip']
    known, end = req.get('version'), clock() + HOLD
    while True:
        current = version(gateway)
        if current != known or clock() >= end:
            return {'status': 'ok', 'version': current}
        sleep(STEP)
