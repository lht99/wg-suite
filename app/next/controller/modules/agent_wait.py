"""Tell an agent at once that its peer list changed.

The agent keeps one request open; it is answered when the list differs from the version the agent
knows, or after HOLD seconds. From version 111 the answer to an agent that asks for it carries the signed list
itself. Otherwise it is only a hint: the agent then asks for the signed list as always, so a wrong hint can cost one
extra request and nothing else.
"""
from contextlib import closing
import hashlib
import hmac
import json
import sqlite3
import time

from modules.agent_registration import _SESSIONS, _claim_nonce, session_key, session_secret, sign_request, signed_list
from modules.gateway_db import db_readonly
from modules.gateway_manager import export_gateway

HOLD, STEP, LOOK = 20, 0.05, 1  # Seconds: one question, between two glances, between two full looks.
ERROR = {'status': 'error', 'message': 'session expired or invalid'}


def version(gateway):
    export = export_gateway(gateway)
    peers = sorted(export['peers'], key=lambda p: p['wg_ip'])
    return hashlib.sha256(json.dumps([peers, sorted(export['removed']), export.get('move'), export.get('udp'), export.get('address'), export.get('wake')], sort_keys=True).encode()).hexdigest()[:32]


def glance(con):
    """Something that differs after every change of the database, of the settings and of a move. It costs almost nothing."""
    from mover import MINE, SEEN
    from settings import STATE

    def moment(path):
        try:
            return path.stat().st_mtime_ns
        except OSError:
            return 0
    return con.execute('PRAGMA data_version').fetchone()[0], *(moment(p) for p in (STATE / 'settings.json', MINE, SEEN))


def hold(known, current, look=LOOK, sleep=time.sleep, clock=time.monotonic, glance=glance):
    """Wait until current() is something else than `known`, at most HOLD seconds. Returns what it is then."""
    end = clock() + HOLD
    with closing(db_readonly()) as con:
        while True:
            try:
                seen = glance(con)
            except sqlite3.Error:
                seen = None  # Being written. Look at everything.
            found, again = current(), clock() + look
            if found != known or clock() >= end:
                return found
            while True:
                sleep(STEP)
                try:
                    if seen is None or glance(con) != seen:
                        break
                except sqlite3.Error:
                    break
                if clock() >= min(again, end):
                    break


def session_of(req, purpose):
    """The session key of a correctly signed, fresh request, or None."""
    token, gateway = req.get('session_id'), req.get('gateway_ip')
    session, now = _SESSIONS.get(token) if isinstance(token, str) else None, int(time.time())
    secret = session_secret(token) if session else ''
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


def agent_wait(req, **timing):
    key = session_of(req, 'wait')
    if key is None:
        return ERROR
    gateway, known = req['gateway_ip'], req.get('version')
    answer = {'status': 'ok', 'version': hold(known, lambda: version(gateway), **timing)}
    session = _SESSIONS.get(req['session_id'])
    if req.get('full') is True and answer['version'] != known and session:
        export = signed_list(gateway, session[1], key, req, 3)
        if export.get('status') == 'ok':
            answer['export'] = export
    return answer
