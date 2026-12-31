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
from modules import route_diagnostics, peer_checks_api

HOLD, STEP, LOOK = 20, 0.05, 1  # Seconds: one question, between two glances, between two full looks.
STEP_MAX = 0.1  # 128: the gap between glances backs off up to here while nothing changes, to cut the idle poll's CPU.
ERROR = {'status': 'error', 'message': 'session expired or invalid'}


def export_version(export):
    """A short, stable hash of everything in an export that the agent must act on. It changes exactly when the list
    the agent would apply changes, so both the long-poll and the 128 version sync use it to tell 'same as before'."""
    peers = sorted(export['peers'], key=lambda p: p['wg_ip'])
    return hashlib.sha256(json.dumps([peers, sorted(export['removed']), export.get('move'), export.get('udp'), export.get('address'), export.get('wake'), export.get('wakes'), export.get('wake_orders'), export.get('password'), export.get('help_refused'), export.get('need_otp'), export.get('otp_off'), export.get('restore')], sort_keys=True).encode()).hexdigest()[:32]


def version(gateway):
    return export_version(export_gateway(gateway))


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
            # 128: There is no in-process signal to wait on — the admin writes the database from the main process while
            # this long-poll runs in the controller_server child — so change is still found by polling glance() (a cheap
            # PRAGMA that reflects a commit from any process). The gap starts short, for a prompt answer when a change is
            # imminent, and backs off up to STEP_MAX during a quiet hold, which cuts the idle poll's CPU. It resets at the
            # next full look, so worst-case latency stays about STEP_MAX, not the whole hold.
            step = STEP
            while True:
                sleep(step)
                step = min(STEP_MAX, step * 1.6)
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
    session = _SESSIONS.get(req['session_id'])
    if req.get('diag_v') == 1 and session:
        peer_checks_api.note(req, gateway, session[1])
        route_diagnostics.note_capable(gateway, session[1], db_readonly, ping=req.get('ping_v') == 1)
    elif session:
        peer_checks_api.note({}, gateway, session[1])
        route_diagnostics.note_unsupported(session[1], db_readonly)
    def current():
        if req.get('diag_v') == 1 and session and route_diagnostics.pending(gateway, connect=db_readonly, owner=session[1],
                ping=req.get('ping_v') == 1, live=route_diagnostics.live_request(req)):
            return 'route-pending'
        if session and peer_checks_api.next_job(gateway, session[1], req):
            return 'route-pending'
        return version(gateway)
    found = hold(known, current, **timing)
    answer = {'status': 'ok', 'version': version(gateway) if found == 'route-pending' else found}
    if req.get('full') is True and answer['version'] != known and session:
        export = signed_list(gateway, session[1], key, req, 3)
        if export.get('status') == 'ok':
            answer['export'] = export
    if found == 'route-pending' and session:
        answer.update(route_diagnostics.response(req, gateway, key, session[1]))
        answer.update(peer_checks_api.next_job(gateway, session[1], req, key))
    if req.get('relay_v') == 1:
        from modules import sync_relay
        answer.update(sync_relay.answer(req, gateway, req['session_id'], session[1]))
    return answer
