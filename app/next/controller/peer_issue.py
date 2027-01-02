"""Peers given out by the Controller: address, live WireGuard entry, configuration and QR code.

They are added to the running interface with `wg set` and written to no configuration file, so a
restart of the interface drops them; keep() puts them back. Peers made elsewhere (WGDashboard,
wg-quick) are not listed here and are never changed.
"""
from contextlib import closing, contextmanager
import ipaddress
import json
import re
import secrets
import sqlite3
import threading
import time

import gateway_host
import host
from modules.gateway_db import address_now, address_orders, db, db_readonly
from peer_removal import tables
import qr
import settings
from settings import Invalid
from version import clean as version_clean
from wg_tunnel import new_key, public_key
from wgenv import DATA

# Reached from everywhere. Any other DNS server is taken for one in the network of the chosen gateway, also when its
# address looks public: some home networks use such ranges.
PUBLIC_DNS = {'1.1.1.1', '1.0.0.1', '1.1.1.2', '1.0.0.2', '1.1.1.3', '1.0.0.3', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112', '9.9.9.10', '208.67.222.222',
              '208.67.220.220', '94.140.14.14', '94.140.15.15'}
TABLE = '''CREATE TABLE IF NOT EXISTS issued_peers (wg_ip TEXT PRIMARY KEY, public_key TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL, created INTEGER NOT NULL)'''
SECRETS = 'issued_secrets'  # Private keys of clients made here, so that their configuration can be opened again.
SECRETS_TABLE = 'CREATE TABLE IF NOT EXISTS issued_secrets (public_key TEXT PRIMARY KEY, private_key TEXT NOT NULL, settings TEXT NOT NULL)'
NAMES = ('Sao Mai', 'Sao Hôm', 'Hải Âu', 'Hải Đăng', 'Bình Minh', 'Hoàng Hôn', 'Cầu Vồng', 'Mây Trắng', 'Gió Biển', 'Gió Mùa',
         'Nắng Mai', 'Mưa Xuân', 'Sương Sớm', 'Trăng Rằm', 'Ngân Hà', 'Sao Băng', 'Biển Xanh', 'Suối Mơ', 'Thác Bạc', 'Đỉnh Núi',
         'Rừng Thông', 'Đồi Chè', 'Cánh Đồng', 'Hoa Sen', 'Hoa Mai', 'Hoa Đào', 'Hoa Sữa', 'Hướng Dương', 'Bằng Lăng', 'Phượng Vĩ',
         'Tre Xanh', 'Lúa Vàng', 'Chim Én', 'Bồ Câu', 'Đại Bàng', 'Họa Mi', 'Cá Heo', 'Cá Voi', 'Hươu Sao', 'Sóc Nâu',
         'Thuyền Buồm', 'La Bàn', 'Cánh Diều', 'Đèn Lồng', 'Đom Đóm', 'San Hô', 'Ngọc Trai', 'Hổ Phách', 'Pha Lê', 'Bầu Trời')
PAUSED = 'CREATE TABLE IF NOT EXISTS paused_peers (public_key TEXT PRIMARY KEY, since INTEGER NOT NULL)'
LABELS = 'CREATE TABLE IF NOT EXISTS admin_api_labels (wg_ip TEXT PRIMARY KEY, public_key TEXT NOT NULL, label TEXT NOT NULL)'


CLIENT_VERSIONS = 'CREATE TABLE IF NOT EXISTS client_versions (public_key TEXT PRIMARY KEY, version TEXT NOT NULL, seen INTEGER NOT NULL)'
_CLIENT_VERSION = {}  # public key -> the version last written, so a write happens only on a change.


def remember_version(public, raw):
    """A client-only machine reports its own agent version with each request; keep the latest so the Controller can
    show it. Written only when it changes, since the report comes again and again."""
    fresh = version_clean(raw) or ''
    if not isinstance(public, str) or _CLIENT_VERSION.get(public) == fresh:
        return
    with closing(db()) as con, con:
        con.execute(CLIENT_VERSIONS)
        if fresh:
            con.execute('INSERT INTO client_versions VALUES(?,?,?) ON CONFLICT(public_key) DO UPDATE SET version=excluded.version, seen=excluded.seen', (public, fresh, int(time.time())))
        else:
            con.execute('DELETE FROM client_versions WHERE public_key=?', (public,))
    _CLIENT_VERSION[public] = fresh


def client_versions(con):
    """public key -> the agent version a client-only machine last reported."""
    return {r[0]: r[1] for r in con.execute('SELECT public_key,version FROM client_versions')} if 'client_versions' in tables(con) else {}


def rows(con):
    if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='issued_peers'").fetchone():
        return []
    return [{'wg_ip': r[0], 'public_key': r[1], 'kind': r[2], 'created': r[3]}
            for r in con.execute('SELECT wg_ip,public_key,kind,created FROM issued_peers ORDER BY created DESC')]


def paused(con):
    return {r[0] for r in con.execute('SELECT public_key FROM paused_peers')} if 'paused_peers' in tables(con) else set()


def live(interface):
    """{public key: its IPv4 networks} on the interface now."""
    result = {}
    for line in host.output('wg', 'show', interface, 'allowed-ips').splitlines():
        key, _, allowed = line.partition('\t')
        nets = [ipaddress.ip_network(a, strict=False) for a in allowed.replace(',', ' ').split() if '/' in a]
        result[key] = [n for n in nets if n.version == 4]
    return result


def holds(nets, ip, network):
    """These routes name this address itself, not just a range that contains the whole network."""
    return any(ip in n and n.prefixlen > network.prefixlen for n in nets)


def used(con, data, current):
    """A test for addresses that were ever given to a machine: their permissions stay in the database."""
    network = ipaddress.ip_network(data['network'])
    known = {r[0] for table in ('gateways', 'wg_peer_registry') for r in con.execute('SELECT wg_ip FROM ' + table)}
    known |= {r['wg_ip'] for r in rows(con)} | {data['address']} | {r['new_ip'] for r in address_orders(con).values() if r['state'] == 'waiting'}
    return lambda ip: str(ip) in known or any(holds(nets, ip, network) for nets in current.values())


def free_address(con, data, current, wanted=''):
    network, taken = ipaddress.ip_network(data['network']), used(con, data, current)
    if wanted:
        try:
            ip = ipaddress.IPv4Address(wanted)
        except ValueError:
            raise Invalid('IP cấp cho máy này không hợp lệ.') from None
        if ip not in network or ip in (network.network_address, network.broadcast_address):
            raise Invalid('IP phải nằm trong dải %s.' % network)
        if taken(ip):
            raise Invalid('IP %s đã có máy dùng hoặc còn dữ liệu quyền cũ. Chọn IP khác.' % ip)
        return str(ip)
    for ip in network.hosts():
        if not taken(ip):
            return str(ip)
    raise Invalid('Dải %s đã hết IP trống.' % network)


def next_address(data):
    with closing(db_readonly()) as con:
        return free_address(con, data, live(data['interface']))


def issue(data, key, kind, label='', wanted='', grants=None, secret=None):
    """Reserve an address and add the peer to WireGuard. Returns the address.

    `grants` is {gateway address: allowed}. The client is registered there at once, so the agents add it
    at their next sync and start sending to it."""
    with closing(db()) as con:
        con.execute(TABLE)
        con.execute(LABELS)
        con.execute(SECRETS_TABLE)
        con.commit()
        con.execute('BEGIN IMMEDIATE')
        try:
            current = live(data['interface'])
            if key in current:
                raise Invalid('Public key này đã có trên %s.' % data['interface'])
            ip = free_address(con, data, current, wanted)
            con.execute('INSERT INTO issued_peers VALUES(?,?,?,?)', (ip, key, kind, int(time.time())))
            if secret:
                con.execute('INSERT INTO issued_secrets VALUES(?,?,?)', (key, *secret))
            if label:
                con.execute('INSERT OR REPLACE INTO admin_api_labels VALUES(?,?,?)', (ip, key, label))
            grant(con, ip, key, grants or {}, int(time.time()))
            host.output('wg', 'set', data['interface'], 'peer', key, 'allowed-ips', ip + '/32')
            try:
                con.commit()
            except sqlite3.Error:
                host.output('wg', 'set', data['interface'], 'peer', key, 'remove')
                raise
        except BaseException:
            con.rollback()
            raise
    return ip


def keep(interface, network):
    """Put back given-out peers that the interface lost. Returns addresses that another peer took."""
    with closing(db_readonly()) as con:
        stopped = paused(con)
        wanted, moving, earlier = [r for r in rows(con) if r['public_key'] not in stopped], address_orders(con), left(con)
    if not wanted:
        return []
    current, blocked = live(interface), []
    for row in wanted:
        ip = ipaddress.ip_address(row['wg_ip'])
        if row['public_key'] in current:
            nets, old = current[row['public_key']], earlier.get(row['public_key'], '')
            if old and old != row['wg_ip'] and ipaddress.ip_network(old + '/32') in nets and ipaddress.ip_network(row['wg_ip'] + '/32') not in nets:
                host.output('wg', 'set', interface, 'peer', row['public_key'], 'allowed-ips', moved_networks(nets, old, row['wg_ip']))
            continue
        if any(holds(nets, ip, network) for nets in current.values()):
            blocked.append(row['wg_ip'])  # Setting it would take the address away from that peer.
            continue
        order = moving.get(row['public_key'])
        host.output('wg', 'set', interface, 'peer', row['public_key'], 'allowed-ips', row['wg_ip'] + '/32' + (',%s/32' % order['new_ip'] if order and order['state'] == 'waiting' else ''))
        with closing(db_readonly()) as con:
            if row not in rows(con) or row['public_key'] in paused(con):  # Changed on the web page in this moment.
                host.output('wg', 'set', interface, 'peer', row['public_key'], 'remove')
    return blocked


def pause(data, ip, key, stop):
    """Lock a device out, or let it in again. Address, permissions and configuration stay."""
    with closing(db()) as con:
        con.execute(PAUSED)
        con.commit()
        con.execute('BEGIN IMMEDIATE')
        try:
            row = con.execute('SELECT kind FROM issued_peers WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone()
            if not row or row[0] != 'client':
                raise Invalid('Chỉ tạm khóa được thiết bị do trang này cấp.')
            if stop:
                con.execute('INSERT OR IGNORE INTO paused_peers VALUES(?,?)', (key, int(time.time())))
                # Agents drop it at their next sync, also when it was the only peer.
                con.execute('UPDATE wg_peer_registry SET active=0,removed_at=? WHERE public_key=?', (int(time.time()), key))
                host.output('wg', 'set', data['interface'], 'peer', key, 'remove')
            else:
                con.execute('DELETE FROM paused_peers WHERE public_key=?', (key,))
                if any(holds(nets, ipaddress.ip_address(ip), ipaddress.ip_network(data['network'])) for k, nets in live(data['interface']).items() if k != key):
                    raise Invalid('IP %s đang có máy khác dùng trên %s.' % (ip, data['interface']))
                host.output('wg', 'set', data['interface'], 'peer', key, 'allowed-ips', ip + '/32')
            con.commit()
        except BaseException:
            con.rollback()
            raise


def traffic(interface):
    """{public key: counters} of every peer, as WireGuard on this VPS sees them."""
    result = {}
    for field in ('latest-handshakes', 'transfer', 'endpoints'):
        for line in host.output('wg', 'show', interface, field).splitlines():
            key, _, value = line.partition('\t')
            row, value = result.setdefault(key, {'handshake': 0, 'received': 0, 'sent': 0, 'endpoint': ''}), value.strip()
            if field == 'latest-handshakes':
                row['handshake'] = int(value) if value.isdigit() else 0
            elif field == 'transfer':
                numbers = value.split()
                if len(numbers) == 2 and all(n.isdigit() for n in numbers):
                    row['received'], row['sent'] = map(int, numbers)
            else:
                row['endpoint'] = value if ':' in value else ''
    return result


def server(data):
    """What a new machine needs to know about this VPS."""
    row = next((r for r in host.interfaces() if r['interface'] == data['interface']), None)
    if row is None or not row['udp_port'] or not row['public_key']:
        raise Invalid('Không đọc được port và public key của %s. Interface có đang bật không?' % data['interface'])
    return {'public_key': row['public_key'], 'endpoint': '%s:%d' % (data['public_host'], row['udp_port'])}


def networks(text):
    result = []
    for part in re.split(r'[\s,;]+', text.strip()):
        if part:
            try:
                result.append(str(ipaddress.ip_network(part, strict=False)))
            except ValueError:
                raise Invalid('“%s” không phải IP hoặc dải mạng.' % part[:60]) from None
    if not 1 <= len(result) <= 20:
        raise Invalid('Nhập từ 1 đến 20 dải mạng đi qua VPN.')
    return result


def machine(version):
    """What an agent runs on, from the version that it reports."""
    return '' if not version else 'Windows' if version.endswith('-win') else 'NAS'


def versions():
    try:
        rows = json.loads(settings.read_text(DATA / 'controller-sync-status.json'))['gateways']
        return {r['wg_ip']: r.get('agent_version') or '' for r in rows}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def relays():
    """Gateways through which devices reach each other, as their agents said."""
    try:
        reports = json.loads(settings.read_text(DATA / 'controller-agent-acks.json'))['reports']
        return {ip for ip, r in reports.items() if isinstance(r, dict) and r.get('relay') is True}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return set()


def lans():
    """({public key: addresses of a gateway in its own LAN}, {gateway: its UDP port}), as agents from version 118 said it."""
    places, ports = {}, {}
    try:
        with closing(db_readonly()) as con:
            if 'agent_settings' in tables(con):
                places = {key: json.loads(text).get('lan') or [] for key, text in con.execute('SELECT public_key,said FROM agent_settings')}
        reports = json.loads(settings.read_text(DATA / 'controller-agent-acks.json'))['reports']
        ports = {ip: r['udp']['port'] for ip, r in reports.items() if isinstance(r, dict) and isinstance(r.get('udp'), dict)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return places, ports


def name(ip, key, label):
    """The name of any machine, shown wherever it appears."""
    label = ' '.join(str(label or '').split())
    if not 1 <= len(label) <= 60 or not label.isprintable():
        raise Invalid('Tên phải từ 1 đến 60 ký tự.')
    with closing(db()) as con, con:
        con.execute(LABELS)
        if not con.execute('SELECT 1 FROM gateways WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone():
            raise Invalid('Máy này đã thay đổi hoặc không còn. Hãy tải lại trang.')
        con.execute('INSERT OR REPLACE INTO admin_api_labels VALUES(?,?,?)', (ip, key, label))
    return label


_LOOK = threading.local()


@contextmanager
def one_look():
    """One answer of the settings page is made of several parts that all ask for the gateways. Inside this they are read
    once, so that `wg` is not started again for each part."""
    _LOOK.found = {}
    try:
        yield
    finally:
        del _LOOK.found


def gateways(data):
    """NAS machines a client can connect to directly, see _gateways. Everybody gets a list of their own."""
    found = getattr(_LOOK, 'found', None)
    if found is None:
        return _gateways(data)
    if data['interface'] not in found:
        found[data['interface']] = _gateways(data)
    return [dict(g) for g in found[data['interface']]]


def _gateways(data):
    """NAS machines a client can connect to directly, with the public endpoint this VPS sees for them.

    WireGuard uses one socket for all peers, so the endpoint seen here is also where the NAS can be
    reached while its agent keeps sending to the client: both sides open their own router.
    """
    seen, now = {}, int(time.time())
    for field in ('endpoints', 'latest-handshakes'):
        for line in host.output('wg', 'show', data['interface'], field).splitlines():
            key, _, value = line.partition('\t')
            seen.setdefault(key, {})[field] = value.strip()
    with closing(db_readonly()) as con:
        found = con.execute("SELECT g.wg_ip,g.public_key FROM gateways g JOIN wg_peer_registry r ON r.wg_ip=g.wg_ip "
                            "AND r.public_key=g.public_key WHERE r.active=1 AND g.role IN ('gateway','dual') ORDER BY g.wg_ip").fetchall()
        labels = {}
        if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_api_labels'").fetchone():
            labels = {(r[0], r[1]): r[2] for r in con.execute('SELECT wg_ip,public_key,label FROM admin_api_labels')}
    result, reported, relay, (places, ports) = [], versions(), relays(), lans()
    for ip, key in found:
        endpoint, stamp = seen.get(key, {}).get('endpoints', ''), seen.get(key, {}).get('latest-handshakes', '0')
        known = ':' in endpoint and stamp.isdigit() and 0 < int(stamp) and now - int(stamp) <= 300
        result.append({'wg_ip': ip, 'public_key': key, 'label': labels.get((ip, key), ''), 'endpoint': endpoint if known else '',
                       'version': reported.get(ip, ''), 'machine': machine(reported.get(ip, '')), 'relay': ip in relay,
                       'lan': places.get(key, []) if ports.get(ip) else [], 'lan_port': ports.get(ip, 0)})
    return sorted(result, key=lambda g: ipaddress.ip_address(g['wg_ip']))  # The lowest address is the one suggested for the Internet.


def default_gateway(data, active):
    """Where devices go to the Internet unless something else was chosen for them: set by the user, else the lowest address."""
    wanted = data.get('default_gateway', '')
    if wanted and all(g['wg_ip'] != wanted for g in active):
        with closing(db_readonly()) as con:
            wanted = address_now(con, wanted)
    return next((g['wg_ip'] for g in active if g['wg_ip'] == wanted), active[0]['wg_ip'] if active else '')


def members(ip, key, active):
    """The gateways that this client belongs to: allowed there and not withdrawn."""
    with closing(db_readonly()) as con:
        own = {r[0] for r in con.execute('SELECT gateway_ip FROM gateway_peers WHERE client_ip=? AND enabled=1', (ip,))}
        own -= {r[0] for r in con.execute('SELECT gateway_ip FROM gateway_peer_denials WHERE peer_public_key=?', (key,))}
    return [g for g in active if g['wg_ip'] in own]


def wanted_grants(form, internet, active):
    """{gateway: allowed} from the list on the page. Without a list a new client belongs to every gateway."""
    chosen = form.get('gateways')
    chosen = {str(c) for c in chosen} if isinstance(chosen, list) else {g['wg_ip'] for g in active}
    return {g['wg_ip']: g['wg_ip'] in chosen or g['wg_ip'] == internet for g in active}


def grant(con, ip, key, grants, now):
    for gateway, allowed in grants.items():
        if allowed:
            allow(con, ip, key, gateway, now)
        else:  # Also keeps the automatic permission for new clients away.
            con.execute('INSERT OR REPLACE INTO gateway_peer_denials(gateway_ip,peer_public_key,revoked_at,reason) VALUES(?,?,?,?)', (gateway, key, now, 'manual_unregister'))
            con.execute('UPDATE gateway_peers SET enabled=0,updated=? WHERE gateway_ip=? AND client_ip=?', (now, gateway, ip))


def section(public, endpoint, allowed, keepalive):
    return '\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = %d\n' % (public, endpoint, ', '.join(allowed), keepalive)


def free_name():
    """A pleasant name that no device has, for one that was left without."""
    with closing(db_readonly()) as con:
        taken = {r[0].casefold() for r in con.execute('SELECT label FROM admin_api_labels')} if 'admin_api_labels' in tables(con) else set()
    for number in range(1, 1000):
        free = [n for n in (name if number == 1 else '%s %d' % (name, number) for name in NAMES) if n.casefold() not in taken]
        if free:
            return secrets.choice(free)
    return ''


def wanted_settings(data, form, active, before=None):
    """(label, settings) from the form, for a new peer or for one that is changed. One gateway may carry the
    Internet; the others only their own address, so the client can reach them and be moved there by hand."""
    label = ' '.join(str(form.get('label') or '').split())
    if len(label) > 60 or not label.isprintable():
        raise Invalid('Tên thiết bị tối đa 60 ký tự.')
    allowed, through = networks(str(form.get('allowed') or data['network'])), []
    chosen = str(form.get('gateway') or '')
    gateway = next((g for g in active if g['wg_ip'] == chosen), None) if chosen else None
    if chosen:
        if gateway is None:
            raise Invalid('NAS %s không còn là gateway đang hoạt động. Hãy tải lại trang.' % chosen[:15])
        endpoint = gateway['endpoint'] or (before['endpoint'] if before and before['gateway'] == chosen else '')
        if not endpoint:
            raise Invalid('NAS %s chưa bắt tay với VPS trong 5 phút qua nên chưa biết địa chỉ công khai của nó. Kiểm tra NAS rồi thử lại.' % chosen)
        through = list(dict.fromkeys([chosen + '/32'] + networks(str(form.get('gateway_allowed') or '0.0.0.0/0'))))
        both = set(allowed) & set(through)
        if both:  # WireGuard gives a network to one peer only, the last one in the file.
            raise Invalid('Dải %s đang khai báo cho cả VPS và NAS. Chỉ để ở một bên.' % sorted(both)[0])
    dns = str(form.get('dns') or '').strip()
    if dns:
        try:
            dns = str(ipaddress.ip_address(dns))
        except ValueError:
            raise Invalid('DNS phải là một địa chỉ IP.') from None
        address, routes = ipaddress.ip_address(dns), [ipaddress.ip_network(n) for n in allowed + through]
        if address.version == 4 and address.is_private and not any(n.version == 4 and address in n for n in routes):
            if not gateway:
                raise Invalid('DNS %s nằm trong mạng riêng mà thiết bị không tới được. Chọn NAS, hoặc dùng DNS khác như 1.1.1.1.' % dns)
            through.append(dns + '/32')
    elif '0.0.0.0/0' in allowed + through:
        dns = '1.1.1.1'  # The DNS of the place where the phone is cannot be reached through the tunnel.
    fallback = str(form.get('dns_fallback') or (before or {}).get('dns_fallback') or '').strip()
    if not fallback:
        fallback = '8.8.8.8' if dns == '1.1.1.1' else ('1.1.1.1' if dns == '8.8.8.8' else '')
    if fallback:
        try:
            fallback = str(ipaddress.ip_address(fallback))
        except ValueError:
            raise Invalid('DNS dự phòng phải là một địa chỉ IP.') from None
        if fallback == dns:
            raise Invalid('DNS chính và DNS dự phòng không được trùng nhau.')
        if ipaddress.ip_address(fallback).is_private and gateway:
            through.append(fallback + '/32')
    listen = settings.port(form['listen'], 'Port UDP của thiết bị') if str(form.get('listen') or '').strip() else 0
    known = dict((before or {}).get('endpoints') or {}, **{g['wg_ip']: g['endpoint'] for g in active if g['endpoint']})
    follow = bool(chosen) and chosen == default_gateway(data, active)  # Such a device moves along when the default is changed.
    grants = wanted_grants(form, chosen, active)
    requested = form.get('backup_exits', (before or {}).get('backup_exits', [])) if chosen and form.get('failover') is True else []
    if not isinstance(requested, list) or any(not isinstance(ip, str) or not grants.get(ip) or ip == chosen for ip in requested):
        raise Invalid('Gateway dự phòng phải là gateway khác đã được cấp quyền cho thiết bị.')
    if len(set(requested)) > 8:
        raise Invalid('Chỉ chọn tối đa 8 gateway dự phòng.')
    backups = list(dict.fromkeys(requested)) if chosen and form.get('failover') is True else []
    return label, {'follow': follow, 'listen': listen, 'relay': bool(chosen) and form.get('relay') is True, 'allowed': allowed, 'gateway': chosen, 'through': through, 'dns': dns, 'dns_fallback': fallback, 'endpoint': endpoint if chosen else '', 'endpoints': known,
                   'backup_exits': backups,
                   'vps_failover': bool(chosen) and form.get('failover') is True,  # May move the Internet to the VPS when the direct punch to this gateway dies.
                   'internet_via_vps': bool(chosen) and form.get('via_vps') is True}  # Carry all Internet over the VPS instead of the gateway, by hand.


def create(data, form):
    """A peer for a phone or computer."""
    active = gateways(data)
    (label, kept), private = wanted_settings(data, form, active), new_key()
    label = label or free_name()
    server(data)  # Refuses before anything is given out.
    key = public_key(private)
    ip = issue(data, key, 'client', label, str(form.get('wg_ip') or '').strip(), wanted_grants(form, kept['gateway'], active), (private, json.dumps(kept)))
    return render(data, ip, label, private, kept, members(ip, key, active), active)


def dns_route(data, kept):
    """The DNS server as a network of its own for the gateway, or ''. Without it the question leaves the tunnel where the
    device is in a network that has the same range, and Windows then drops it; or no route leads there at all."""
    if not kept.get('dns') or not kept.get('gateway'):
        return ''
    dns, routes = ipaddress.ip_address(kept['dns']), [ipaddress.ip_network(n) for n in kept['allowed']]
    if dns.version != 4 or dns in ipaddress.ip_network(data['network']) or any(n.version == 4 and n.prefixlen and dns in n for n in routes):
        return ''
    through = [ipaddress.ip_network(n) for n in kept['through']]
    return '' if kept['dns'] in PUBLIC_DNS and any(n.version == 4 and dns in n for n in through + routes) else kept['dns'] + '/32'


def dns_routes(data, kept):
    """Private DNS servers each need a host route through the active gateway."""
    result = []
    for field in ('dns', 'dns_fallback'):
        item = dict(kept, dns=kept.get(field, ''))
        route = dns_route(data, item)
        if route and route not in result:
            result.append(route)
    return result


def follow_default(data, kept, own, active):
    """The settings with the present default gateway, for a device that follows it. A DNS server in the
    network behind the earlier gateway is still reached through that one."""
    now, before = default_gateway(data, active), kept['gateway']
    if not before or now == before or not kept.get('follow', True) or now not in [g['wg_ip'] for g in own]:
        return kept, {}
    local = dns_routes(data, kept)
    routes = [n for n in kept['through'] if n not in ([before + '/32'] + local)]
    return dict(kept, gateway=now, through=[now + '/32'] + routes), {before: local} if local and before in [g['wg_ip'] for g in own] else {}


def parts(data, kept, own, active, requester=None):
    """(settings, peers, addresses of gateways that cannot be reached yet) as they should be now."""
    vps, missing = server(data), []
    old = kept
    kept, extra = follow_default(data, kept, own, active)
    main = next((g for g in own if g['wg_ip'] == kept['gateway']), None)
    if main and not extra:
        kept = dict(kept, through=kept['through'] + dns_routes(data, kept))
    known = dict(kept.get('endpoints') or {}, **({old['gateway']: old['endpoint']} if old.get('endpoint') else {}))
    relay = bool(kept.get('relay') and main and main.get('relay') and (main['endpoint'] or known.get(main['wg_ip'])))
    if relay:  # Every other device is reached through the main gateway; only the VPS itself stays direct.
        inside = ipaddress.ip_network(data['network'])
        there = [n for n in kept['allowed'] if ipaddress.ip_network(n).version != 4 or not ipaddress.ip_network(n).subnet_of(inside)]
        own = [main] + [g for g in own if g != main and (g['wg_ip'] in extra or g['wg_ip'] in kept.get('backup_exits', []))]
        kept = dict(kept, allowed=[data['address'] + '/32'] + there, through=kept['through'] + [data['network']])
    peers = [{'wg_ip': data['address'], 'label': 'VPS', 'internet': False, 'live': True, 'public_key': vps['public_key'], 'endpoint': vps['endpoint'], 'allowed_ips': kept['allowed'], 'keepalive': 25}]
    if requester:
        from modules.endpoint_discovery import catalog
        endpoints = catalog(data)
    else:
        endpoints = None
    for gateway in sorted(own, key=lambda g: g['wg_ip'] != kept['gateway']):  # The one for the Internet first.
        choice = endpoints.select(requester, gateway['wg_ip']) if endpoints else {}
        internet = gateway['wg_ip'] == kept['gateway']
        endpoint = choice.get('endpoint', '') if endpoints else gateway['endpoint'] or known.get(gateway['wg_ip'], '')
        if not endpoint:
            missing.append(gateway['wg_ip'])
            if not endpoints:
                continue
        # Short keepalive there, so the direct path stays open and comes back quickly.
        peers.append({'wg_ip': gateway['wg_ip'], 'label': gateway['label'] or gateway.get('machine', ''), 'internet': internet, 'live': bool(endpoint), 'public_key': gateway['public_key'], 'endpoint': endpoint,
                      'allowed_ips': kept['through'] if internet else [gateway['wg_ip'] + '/32'] + extra.get(gateway['wg_ip'], []), 'keepalive': 2 if internet else 25,
                      'lan': gateway.get('lan', []), 'lan_port': gateway.get('lan_port', 0),
                      **({'endpoint_source': choice.get('endpoint_source', 'relay')} if endpoints else {})})
    if kept.get('internet_via_vps'):  # Carry all Internet over the VPS by hand, not through the gateway.
        for p in peers[1:]:
            if '0.0.0.0/0' in p['allowed_ips']:
                p['allowed_ips'] = [n for n in p['allowed_ips'] if n != '0.0.0.0/0']
                p['internet'] = False
                peers[0]['allowed_ips'] = peers[0]['allowed_ips'] + ['0.0.0.0/0']
    return kept, once(peers, data['address']), missing


def once(peers, vps):
    """Every network at one peer only. WireGuard gives it to the last one that names it, but a computer that keeps its
    own configuration refuses such a list. This happens when the address of another gateway was typed as a network."""
    taken = set()
    for peer in reversed(peers):
        peer['allowed_ips'] = [n for n in dict.fromkeys(peer['allowed_ips']) if n not in taken]
        taken.update(peer['allowed_ips'])
    if not peers[0]['allowed_ips']:
        peers[0]['allowed_ips'] = [vps + '/32']
    return peers


def for_machine(data, ip, key, discover=False):
    """For a computer that keeps its own configuration up to date. It adds its private key itself."""
    kept, active = stored(ip, key)[1], gateways(data)
    kept, peers, missing = parts(data, kept, members(ip, key, active), active, requester=ip if discover else None)
    label = next((r['label'] for r in listed() if r['public_key'] == key), '')
    failover = bool(kept.get('vps_failover')) and any(p.get('internet') for p in peers)  # Only when a gateway carries the Internet.
    backups = [p['wg_ip'] for p in peers if p['wg_ip'] in kept.get('backup_exits', []) and not p.get('internet') and p['wg_ip'] != data['address']] if failover else []
    return {'address': ip, 'network': data['network'], 'label': label, 'dns': kept['dns'], 'dns_fallback': kept.get('dns_fallback', ''), 'peers': peers, 'missing': missing, 'failover': failover, 'backup_exits': backups}


def render(data, ip, label, private, kept, own, active, only=None, home=''):
    """The configuration as it should be now: every gateway that the client belongs to, with current addresses.
    `only` leaves gateways out of this copy, for a shorter QR code. The device keeps its permission for all of them.
    `home` names the gateway in whose LAN this copy is used: many routers do not lead back to their own public address."""
    given, extra = follow_default(data, kept, own, active)  # As the user chose it; a relay changes it for the configuration only.
    needed = {given['gateway'], *extra}  # The Internet and the DNS server depend on these.
    taken = [g for g in own if only is None or g['wg_ip'] in only or g['wg_ip'] in needed]
    names, placed = [], []
    for g in taken:
        at, said = gateway_host.endpoint(g)
        if said and (said['state'] == 'other' or said.get('shifted')):
            names.append({'wg_ip': g['wg_ip'], 'label': g['label'] or g.get('machine', ''), **said})
        placed.append(dict(g, endpoint='%s:%d' % (g['lan'][0].partition('/')[0], g['lan_port']) if g['wg_ip'] == home and g.get('lan') else at))
    kept, peers, missing = parts(data, kept, placed, active)
    shown = [{k: p[k] for k in ('wg_ip', 'label', 'internet')} for p in peers[1:]]
    dns_text = ', '.join(x for x in (kept.get('dns'), kept.get('dns_fallback')) if x)
    text = '[Interface]\nPrivateKey = %s\nAddress = %s/32\n%s%s' % (private, ip, 'ListenPort = %d\n' % kept['listen'] if kept.get('listen') else '', 'DNS = %s\n' % dns_text if dns_text else '')
    text += ''.join(section(p['public_key'], p['endpoint'], p['allowed_ips'], p['keepalive']) for p in peers)
    if not private:
        text = ''  # The key never left that computer.
    try:
        side, drawn = qr.path(text) if text else (0, '')
    except ValueError:
        side, drawn = 0, ''
    settings_view = {'gateways': [g['wg_ip'] for g in own], 'gateway': given['gateway'], 'dns': given['dns'], 'relay': bool(given.get('relay')), 'failover': bool(given.get('vps_failover')), 'backup_exits': given.get('backup_exits', []), 'via_vps': bool(given.get('internet_via_vps')), 'listen': given.get('listen', 0), 'allowed': ', '.join(given['allowed']),
                     'through': ', '.join(n for n in given['through'] if n not in (given['gateway'] + '/32', given['dns'] + '/32'))}
    if given.get('dns_fallback'):
        settings_view['dns_fallback'] = given['dns_fallback']
    return {'wg_ip': ip, 'label': label, 'managed': not private, 'config': text, 'file': 'wg-%s%s.conf' % (ip.rpartition('.')[2], '-nha' if home else ''), 'names': names, 'home': home,
            'homes': [{'wg_ip': g['wg_ip'], 'label': g['label'] or g.get('machine', ''), 'lan': g['lan'][0].partition('/')[0]} for g in taken if g.get('lan')],
            'gateway': next((g['wg_ip'] for g in shown if g['internet']), ''), 'gateways': shown, 'missing': missing, **({'public_key': public_key(private)} if private else {}),
            'choices': [{'wg_ip': g['wg_ip'], 'label': g['label'] or g.get('machine', ''), 'needed': g['wg_ip'] in needed, 'taken': g in taken} for g in own], 'settings': settings_view, 'qr': {'side': side, 'path': drawn, 'longest': qr.LONGEST}}


def stored(ip, key):
    """(private key, settings) of a peer made here."""
    with closing(db_readonly()) as con:
        row = SECRETS in tables(con) and con.execute(
            'SELECT s.private_key,s.settings FROM issued_secrets s JOIN issued_peers p ON p.public_key=s.public_key '
            'WHERE p.wg_ip=? AND p.public_key=?', (ip, key)).fetchone()
    if not row:
        raise Invalid('Peer này không có khóa riêng trên VPS nên không mở lại config được. Hãy xóa rồi tạo lại.')
    return row[0], json.loads(row[1])


def left(con):
    """{public key: earlier address}. A file that is not ours may still name it when the interface starts again."""
    return dict(con.execute('SELECT public_key,wg_ip FROM left_addresses')) if 'left_addresses' in tables(con) else {}


def adopt(con, ip, key, kind):
    """From now on this page answers for the address of a machine that was added elsewhere."""
    con.execute(TABLE)
    con.execute('INSERT OR IGNORE INTO issued_peers VALUES(?,?,?,?)', (ip, key, kind, int(time.time())))


def leave(con, ip, key):
    con.execute('CREATE TABLE IF NOT EXISTS left_addresses (public_key TEXT PRIMARY KEY, wg_ip TEXT NOT NULL)')
    con.execute('INSERT OR REPLACE INTO left_addresses VALUES(?,?)', (key, ip))


def rename(con, ip, key, wanted, now):
    """Another address for a device, with everything that is stored under the earlier one."""
    have = tables(con)
    con.execute('DELETE FROM gateway_peers WHERE client_ip=? OR gateway_ip=?', (wanted, wanted))  # Left over from a machine that is gone.
    con.execute('DELETE FROM gateway_peer_denials WHERE gateway_ip=?', (wanted,))
    for table in ('issued_peers', 'gateways', 'wg_peer_registry', 'admin_api_labels', 'admin_gateway_roles'):
        if table in have:
            con.execute('UPDATE %s SET wg_ip=? WHERE wg_ip=? AND public_key=?' % table, (wanted, ip, key))
    for number, routes in con.execute('SELECT id,allowed_ips FROM gateway_peers WHERE client_ip=?', (ip,)).fetchall():
        routes = [wanted + '/32' if r.strip() == ip + '/32' else r.strip() for r in (routes or ip + '/32').split(',')]
        con.execute('UPDATE gateway_peers SET client_ip=?,allowed_ips=?,updated=? WHERE id=?', (wanted, ','.join(routes), now, number))
    leave(con, ip, key)
    return wanted


def moved_networks(nets, old, new):
    """What WireGuard accepts from a machine, with its new address instead of the earlier one."""
    return ','.join([new + '/32'] + [str(n) for n in nets if str(n) not in (old + '/32', new + '/32')])


def move(data, ip, key, wanted):
    """Another address for any device, also one that was made elsewhere. Its other settings stay."""
    wanted = str(wanted or '').strip()
    if not wanted:
        raise Invalid('Hãy nhập IP mới.')
    with closing(db_readonly()) as con:
        if not con.execute('SELECT 1 FROM gateways WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone() and not any((r['wg_ip'], r['public_key']) == (ip, key) for r in rows(con)):
            raise Invalid('Thiết bị đã thay đổi hoặc không còn. Hãy tải lại trang.')
    if wanted != ip:
        with closing(db()) as con:
            con.execute(TABLE)
            con.commit()
            con.execute('BEGIN IMMEDIATE')
            try:
                role = con.execute('SELECT role FROM gateways WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone()
                issued = con.execute('SELECT 1 FROM issued_peers WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone()
                if not role and not issued:
                    raise Invalid('Thiết bị đã thay đổi hoặc không còn. Hãy tải lại trang.')
                if role and role[0] != 'client':
                    raise Invalid('Máy này đang là gateway. Hãy đổi IP ở mục Gateway.')
                current = live(data['interface'])
                wanted = free_address(con, data, current, wanted)
                if not issued:
                    adopt(con, ip, key, 'client')
                rename(con, ip, key, wanted, int(time.time()))
                if key in current:  # Not a locked one.
                    host.output('wg', 'set', data['interface'], 'peer', key, 'allowed-ips', moved_networks(current[key], ip, wanted))
                try:
                    con.commit()
                except sqlite3.Error:
                    if key in current:
                        host.output('wg', 'set', data['interface'], 'peer', key, 'allowed-ips', moved_networks(current[key], wanted, ip))
                    raise
            except BaseException:
                con.rollback()
                raise
    row = next((r for r in listed() if r['public_key'] == key), {})
    return {'wg_ip': wanted, 'managed': bool(row.get('managed')), 'config': bool(row.get('config'))}


def change(data, ip, key, form):
    """Give a peer another address, DNS, NAS or networks. Its keys stay, its configuration has to be read again."""
    private, before = stored(ip, key)
    active = gateways(data)
    if not isinstance(form.get('gateways'), list):
        form = dict(form, gateways=[g['wg_ip'] for g in members(ip, key, active)])
    label, kept = wanted_settings(data, form, active, before)
    grants = wanted_grants(form, kept['gateway'], active)
    label = label or next((r['label'] for r in listed() if r['public_key'] == key), '') or free_name()
    wanted = str(form.get('new_ip') or '').strip() or ip
    server(data)
    with closing(db()) as con:
        con.execute(LABELS)
        con.commit()
        con.execute('BEGIN IMMEDIATE')
        try:
            if not con.execute('SELECT 1 FROM issued_peers WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone():
                raise Invalid('Peer đã thay đổi hoặc không còn. Hãy tải lại trang.')
            role, on = con.execute('SELECT role FROM gateways WHERE wg_ip=? AND public_key=?', (ip, key)).fetchone(), key not in paused(con)
            now = int(time.time())
            if wanted != ip:
                if role and role[0] != 'client':
                    raise Invalid('Máy này đang là gateway nên không đổi IP ở đây.')
                wanted = rename(con, ip, key, free_address(con, data, live(data['interface']), wanted), now)
            grant(con, wanted, key, grants, now)
            con.execute('INSERT OR REPLACE INTO admin_api_labels VALUES(?,?,?)', (wanted, key, label))
            con.execute('UPDATE issued_secrets SET settings=? WHERE public_key=?', (json.dumps(kept), key))
            if wanted != ip and on:
                host.output('wg', 'set', data['interface'], 'peer', key, 'allowed-ips', wanted + '/32')
            try:
                con.commit()
            except sqlite3.Error:
                if wanted != ip and on:
                    host.output('wg', 'set', data['interface'], 'peer', key, 'allowed-ips', ip + '/32')
                raise
        except BaseException:
            con.rollback()
            raise
    return render(data, wanted, label, private, kept, members(wanted, key, active), active)


def allow(con, ip, key, gateway, now):
    """Permission on another NAS. The client may not be registered yet if it never had one."""
    con.execute("INSERT OR IGNORE INTO gateways(wg_ip,role,public_key,updated) VALUES(?,'client',?,?)", (ip, key, now))
    con.execute('INSERT OR IGNORE INTO wg_peer_registry(public_key,wg_ip,active,last_seen) VALUES(?,?,1,?)', (key, ip, now))
    con.execute('DELETE FROM gateway_peer_denials WHERE gateway_ip=? AND peer_public_key=?', (gateway, key))
    con.execute('INSERT INTO gateway_peers(gateway_ip,client_ip,enabled,updated,allowed_ips) VALUES(?,?,1,?,?) '
                'ON CONFLICT(gateway_ip,client_ip) DO UPDATE SET enabled=1,updated=excluded.updated', (gateway, ip, now, ip + '/32'))


def show(data, ip, key, only=None, home=''):
    """Open the configuration of a peer made here again, with all its gateways or only some."""
    private, kept = stored(ip, key)
    label = next((r['label'] for r in listed() if r['public_key'] == key), '')
    active = gateways(data)
    return render(data, ip, label, private, kept, members(ip, key, active), active, only, home)


def tunnel_of(data, ip):
    """What a gateway needs for its interface."""
    return dict(server(data), address='%s/%d' % (ip, ipaddress.ip_network(data['network']).prefixlen), vps_ip=data['address'], port=data['port'])


def for_agent(data, key, wanted=''):
    """Peer for a gateway that has no interface yet. The agent made the key; only the public part came here."""
    server(data)  # First: without it nothing is made.
    ip = issue(data, key, 'agent', '', wanted)
    return ip, tunnel_of(data, ip)


def for_client(data, key, form):
    """Peer for a computer that only uses the VPN and asks for its configuration again and again."""
    active = gateways(data)
    label, kept = wanted_settings(data, form, active)
    vps, label = server(data), label or free_name()
    ip = issue(data, key, 'client', label, str(form.get('wg_ip') or '').strip(), wanted_grants(form, kept['gateway'], active), ('', json.dumps(kept)))
    return ip, dict(vps, vps_ip=data['address'], port=data['port'], config=for_machine(data, ip, key))


def listed():
    with closing(db_readonly()) as con:
        result = rows(con)
        opened = {r[0]: bool(r[1]) for r in con.execute("SELECT public_key,private_key<>'' FROM issued_secrets")} if SECRETS in tables(con) else {}
        stopped = paused(con)
        config = {r[0]: json.loads(r[1]) for r in con.execute('SELECT public_key,settings FROM issued_secrets')} if opened else {}
        vers = client_versions(con)
        for row in result:
            row['agent_version'] = vers.get(row['public_key'], '')
            kept = config.get(row['public_key'], {})
            row['gateway'], row['through'] = kept.get('gateway', ''), [n for n in kept.get('through', ()) if n != kept['gateway'] + '/32']
            row['failover'] = bool(kept.get('vps_failover'))
            row['via_vps'] = bool(kept.get('internet_via_vps'))
            row['config'], row['managed'], row['paused'] = row['public_key'] in opened, opened.get(row['public_key']) is False, row['public_key'] in stopped
        if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_api_labels'").fetchone():
            labels = {(r[0], r[1]): r[2] for r in con.execute('SELECT wg_ip,public_key,label FROM admin_api_labels')}
            for row in result:
                row['label'] = labels.get((row['wg_ip'], row['public_key']), '')
    return result
