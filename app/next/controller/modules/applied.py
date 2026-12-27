"""What agents really use, told in the log of the container and in the journal on the web page.

An agent reports the AllowedIPs of WireGuard every two seconds. Here a change, an error, and a saved value that is
still not in use after a minute each become one line. Nothing here changes a peer or an answer.
"""
from contextlib import closing
import sqlite3

import version

from modules.gateway_db import db, db_readonly

LATE, LOOK = 60, 15
_LOOKED, _LATE, _SENT = {}, {}, {}


def words(value):
    return ', '.join(sorted(value.split(',')))


def note(gateway, peer, text):
    names = {}
    try:
        with closing(db_readonly()) as con:
            names = dict(con.execute('SELECT wg_ip,label FROM admin_api_labels WHERE wg_ip IN (?,?)', (gateway, peer)))
    except sqlite3.Error:
        pass
    called = lambda ip: '%s (%s)' % (names[ip], ip) if names.get(ip) else ip
    text = text.format(gateway=called(gateway), peer=called(peer))
    print(version.now(), text, flush=True)
    try:
        from admin_api import Store
        with closing(db()) as con, con:
            Store.audit(con, 'agent_apply', gateway + '/' + peer, {}, {'text': text})
    except sqlite3.Error as exc:
        print('Không ghi được nhật ký: ' + type(exc).__name__, flush=True)


def sent(gateway, response):
    """An agent has fetched its list just now: say what is new in it."""
    now = {p['wg_ip']: (p['allowed_ips'], p.get('through', '')) for p in response.get('peers', ())}
    before = _SENT.get(gateway)
    _SENT[gateway] = now
    if before is None:
        return  # The first list after a start is not news.
    for ip, (allowed, through) in now.items():
        if before.get(ip) != (allowed, through):
            note(gateway, ip, 'Đã gửi cho gateway {gateway}: {peer}, AllowedIPs %s%s' % (words(allowed), ', dải đi qua gateway %s' % words(through) if through else ''))
    for ip in before.keys() - now.keys():
        note(gateway, ip, 'Đã gửi cho gateway {gateway}: gỡ {peer}')


def saved(gateway):
    """{peer: (AllowedIPs, when it was saved)} that this gateway should use."""
    with closing(db_readonly()) as con:
        return {ip: (value or ip + '/32', at or 0) for ip, value, at in con.execute(
            "SELECT gp.client_ip,gp.allowed_ips,gp.updated FROM gateway_peers gp JOIN gateways g ON g.wg_ip=gp.client_ip "
            "JOIN wg_peer_registry r ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key AND r.active=1 WHERE gp.gateway_ip=? AND gp.enabled=1 AND gp.client_ip<>gp.gateway_ip "
            "AND NOT EXISTS (SELECT 1 FROM gateway_peer_denials d WHERE d.gateway_ip=gp.gateway_ip AND d.peer_public_key=g.public_key)", (gateway,))}


def same(left, right):
    return {p.strip() for p in left.split(',')} == {p.strip() for p in right.split(',')}


def expected(value, peer, manual):
    """What an agent can be using: without the networks that a rule set by hand on that machine keeps with another peer."""
    held = {m['network'] for m in manual or () if m['state'] == 'other' and m['wanted'] == peer}
    return ','.join(n for n in value.split(',') if n.strip() not in held) if held else value


MANUAL = {'on': 'agent {gateway} đang dùng route thủ công %s qua {peer}', 'same': 'ĐÃ CÓ RULE THỦ CÔNG: agent {gateway} đã có sẵn %s qua {peer}',
          'other': 'ĐÃ CÓ RULE THỦ CÔNG: agent {gateway} giữ %s qua {peer}, không chuyển cho %s', 'blocked': 'LỖI: route thủ công %s qua {peer} trên agent {gateway} chưa dùng được: %s',
          'gone': 'LỖI: route thủ công %s trên agent {gateway} đi qua {peer}, nhưng máy này không còn trong danh sách của nó'}


def by_hand(gateway, before, after):
    """News about the networks that were set on the machine itself."""
    was = {m['network']: m for m in before or ()}
    for m in after or ():
        old = was.pop(m['network'], None)
        if m['state'] in MANUAL and (old is None or any(old[k] != m[k] for k in ('peer', 'state', 'wanted', 'detail'))):
            words = (m['network'],) + ((m['wanted'] + (' (%s)' % m['detail'] if m['detail'] else ''),) if m['state'] == 'other' else (m['detail'],) if m['state'] == 'blocked' else ())
            note(gateway, m['peer'], MANUAL[m['state']] % tuple(w.replace('{', '(').replace('}', ')') for w in words))
    for m in was.values():
        note(gateway, m['peer'], 'agent {gateway} đã xóa route thủ công %s qua {peer}' % m['network'])


def watch(gateway, old, record, now):
    """Compare two reports of one gateway. `problems` is {peer: reason} as the agent gave it."""
    before, after = old.get('routes') or {}, record.get('routes') or {}
    changed = [ip for ip, r in after.items() if r['present'] and before and (
        not before.get(ip, {}).get('present') or before[ip]['allowed_ips'] != r['allowed_ips'])]
    gone = [ip for ip, r in after.items() if not r['present'] and before.get(ip, {}).get('present')]
    was, bad = old.get('problems') or {}, record.get('problems') or {}
    if 'manual' in old and old['manual'] != record.get('manual'):
        by_hand(gateway, old['manual'], record.get('manual'))
    due = now - _LOOKED.get(gateway, 0) >= LOOK
    if not (changed or gone or was != bad or due or old.get('manual') != record.get('manual')):
        return
    _LOOKED[gateway] = now
    wanted = {ip: (expected(value, ip, record.get('manual')), at) for ip, (value, at) in saved(gateway).items()}
    for ip in changed:
        value, config = after[ip]['allowed_ips'], wanted.get(ip)
        end = '' if config is None else ', khớp cấu hình' if same(value, config[0]) else ', KHÁC cấu hình đã lưu (%s)' % words(config[0])
        note(gateway, ip, ('THÀNH CÔNG: ' if end == ', khớp cấu hình' else '') + 'agent {gateway} đang dùng AllowedIPs %s cho {peer}%s' % (words(value), end))
    for ip in gone:
        note(gateway, ip, 'agent {gateway} đã gỡ {peer}')
    for ip, why in bad.items():
        if was.get(ip) != why:
            note(gateway, ip, 'LỖI: agent {gateway} không đặt được tham số cho {peer}: ' + why.replace('{', '(').replace('}', ')'))
    for ip in was.keys() - bad.keys():
        note(gateway, ip, 'agent {gateway} đã hết lỗi với {peer}')
    if after:  # An agent that reports no AllowedIPs cannot be compared.
        late = {ip: value for ip, (value, at) in wanted.items() if now - at > LATE and not (after.get(ip, {}).get('present') and same(after[ip]['allowed_ips'], value))}
        for ip, value in late.items():
            if _LATE.get((gateway, ip)) != value and ip not in bad and ip not in changed:
                using = after.get(ip, {})
                note(gateway, ip, 'CHƯA ÁP DỤNG: đã lưu AllowedIPs %s cho {peer} hơn một phút mà agent {gateway} %s' % (
                    words(value), 'vẫn dùng ' + words(using['allowed_ips']) if using.get('present') else 'chưa thêm thiết bị này'))
        for key in [k for k in _LATE if k[0] == gateway]:
            del _LATE[key]
        _LATE.update({(gateway, ip): value for ip, value in late.items()})
