"""A machine asks the old VPS, at its public address, where the Controller went, and says what stopped it.

The only question of a machine that is still answered after the end of a move: the interface is off then, and
the list of peers belongs to the new VPS. Signed like a registration; the answer is signed with the same key.
"""
from contextlib import closing
import os

import mover
from modules.agent_registration import _authenticate, sign_request
from modules.gateway_db import db_readonly


def agent_move(req):
    try:
        _authenticate(req)
        with closing(db_readonly()) as con:
            row = con.execute('SELECT public_key FROM gateways WHERE wg_ip=?', (str(req.get('wg_ip')),)).fetchone()
        if row is None or row[0] != req.get('public_key'):
            raise ValueError('unknown machine')
    except (ValueError, TypeError):
        return {'status': 'error', 'message': 'invalid request'}
    if isinstance(req.get('report'), str) and req['report']:
        mover.report(req['wg_ip'], req['report'][:300])
    answer = mover.direction()
    return {'status': 'ok', 'answer': answer, 'mac': sign_request({'protocol': 'agent-move-v1', 'nonce': req['nonce'], 'answer': answer}, os.environ['WG_AGENT_REGISTRATION_KEY'])}
