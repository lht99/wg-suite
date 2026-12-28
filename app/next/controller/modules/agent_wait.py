"""Tell an agent at once that its peer list changed.

The agent keeps one request open; it is answered when the list differs from the version the agent
knows, or after HOLD seconds. From version 111 the answer to an agent that asks for it carries the signed list
itself. Otherwise it is only a hint: the agent then asks for the signed list as always, so a wrong hint can cost one
extra request and nothing else.
"""
from contextlib import closing
import hashlib
import json
import sqlite3
import time

from modules.agent_registration import _SESSIONS, session_of, signed_list
from modules.gateway_db import db_readonly
from modules.gateway_manager import export_gateway

HOLD, STEP, LOOK = 20, 0.05, 1  # Seconds: one question, between two glances, between two full looks.
ERROR = {'status': 'error', 'message': 'session expired or invalid'}


def version(gateway):
    export = export_gateway(gateway)
    peers = sorted(export['peers'], key=lambda p: p['wg_ip'])
    return hashlib.sha256(json.dumps([peers, sorted(export['removed']), export.get('move'), export.get('udp'), export.get('address'), export.get('wake'), export.get('wakes'), export.get('wake_orders'), export.get('password'), export.get('help_refused'), export.get('need_otp'), export.get('otp_off'), export.get('restore')], sort_keys=True).encode()).hexdigest()[:32]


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
