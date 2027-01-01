"""Select endpoints from authenticated observations for an already authorized link."""
from contextlib import closing
import base64
import ipaddress
import json
import re
import sqlite3
import subprocess
import threading
import time

import gateway_host
import settings
from modules.gateway_db import db_readonly
from wgenv import DATA

FRESH = 300
_WG_LOCK = threading.Lock()
_WG_CACHE = {}


def address(value, public=True):
    """Accept a literal WireGuard socket address, never a hostname or a VPN address."""
    if not isinstance(value, str) or len(value) > 128:
        return ''
    host, sep, port = value.rpartition(':')
    if not sep or not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        return ''
    try:
        ip = ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        return ''
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local or (public and not ip.is_global) or (not public and not ip.is_private):
        return ''
    return ('[%s]:%s' if ip.version == 6 else '%s:%s') % (ip, port)


def fresh(stamp, now):
    return type(stamp) is int and 0 < stamp <= now and now - stamp <= FRESH


def observe(meta, peers, previous, at, now):
    """Bind a signed sample to peer keys and its original measurement time."""
    if (not isinstance(meta, dict) or set(meta) != {'at', 'peers'} or type(meta['at']) is not int
            or not 0 < meta['at'] <= at or not 0 <= now - meta['at'] <= 60
            or not isinstance(meta['peers'], dict) or len(meta['peers']) > 256):
        raise ValueError('invalid endpoint observation')
    for ip, key in meta['peers'].items():
        if str(ipaddress.IPv4Address(ip)) != ip or not isinstance(key, str) or len(base64.b64decode(key, validate=True)) != 32:
            raise ValueError('invalid endpoint identity')
    if meta['at'] <= (previous.get('sample_at') or 0):
        return previous
    result = {'sample_at': meta['at']}
    for peer in peers:
        ip, key = peer['wg_ip'], meta['peers'].get(peer['wg_ip'])
        endpoint = peer.get('endpoint', '')
        if not key or not endpoint:
            continue
        old = previous.get(ip, {})
        same = old.get('public_key') == key and old.get('endpoint') == endpoint
        stamp = peer.get('handshake', 0)
        stamp = stamp if type(stamp) is int and 0 < stamp <= meta['at'] else 0
        if same:
            stamp = max(stamp, old.get('at', 0))
            if (0 < meta['at'] - previous.get('sample_at', 0) <= 45
                    and all(type(peer.get(k)) is int and type(old.get(k)) is int and peer[k] > old[k] for k in ('rx_bytes', 'tx_bytes'))):
                stamp = meta['at']
        result[ip] = dict(public_key=key, endpoint=endpoint, at=stamp,
                          rx_bytes=peer.get('rx_bytes'), tx_bytes=peer.get('tx_bytes'))
    return result


def reports():
    try:
        path = DATA / 'controller-agent-acks.json'
        if path.stat().st_size > 1048576:
            return {}
        value = json.loads(settings.read_text(path))
        return value.get('reports', {}) if value.get('version') == 2 else {}
    except (OSError, ValueError, AttributeError):
        return {}


class Catalog:
    def __init__(self, now, identities, grants, direct, observed, hosts=None, lans=None):
        self.now, self.identities, self.grants = now, identities, grants
        self.direct, self.observed, self.hosts = direct, observed, hosts or {}
        self.lans = lans or {}

    def same_lan(self, requester, reporter, endpoint):
        """Only share a private socket when both agents have the same observed WAN and LAN."""
        local = address(endpoint, public=False)
        a = self.direct.get(self.identities.get(requester), {})
        b = self.direct.get(self.identities.get(reporter), {})
        x, y = address(a.get('endpoint')), address(b.get('endpoint'))
        if not local or not x or not y or not fresh(a.get('handshake'), self.now) or not fresh(b.get('handshake'), self.now):
            return ''
        if x.rpartition(':')[0] != y.rpartition(':')[0]:
            return ''
        try:
            ip = ipaddress.ip_address(local.rpartition(':')[0].strip('[]'))
            networks = lambda who: {ipaddress.ip_interface(v).network for v in self.lans.get(self.identities[who], [])[:8]}
            return local if any(ip in net for net in networks(requester) & networks(reporter)) else ''
        except (ValueError, KeyError, TypeError):
            return ''

    def allowed(self, requester, target):
        return (requester != target and requester in self.identities and target in self.identities
                and ((requester, target) in self.grants or (target, requester) in self.grants))

    def select(self, requester, target):
        if not self.allowed(requester, target):
            return {}
        key = self.identities[target]
        for reporter, report in self.observed.items():
            if reporter not in self.identities or not isinstance(report, dict) or report.get('reporter_key') != self.identities[reporter]:
                continue
            row = (report.get('endpoint_evidence') or {}).get(target, {})
            if (isinstance(row, dict) and row.get('public_key') == key and (reporter, target) in self.grants
                    and fresh(row.get('at'), self.now)):
                lan = self.same_lan(requester, reporter, row.get('endpoint'))
                if lan:
                    return dict(endpoint=lan, endpoint_source='lan', endpoint_seen_at=row['at'])
        row = self.direct.get(key, {})
        endpoint, at = address(row.get('endpoint')), row.get('handshake')
        if endpoint and fresh(at, self.now):
            return dict(endpoint=endpoint, endpoint_source='handshake_vps', endpoint_seen_at=at)
        candidates = []
        for reporter, report in self.observed.items():
            if reporter == requester or not isinstance(report, dict) or reporter not in self.identities:
                continue
            if report.get('reporter_key') != self.identities[reporter] or (reporter, target) not in self.grants:
                continue
            row = (report.get('endpoint_evidence') or {}).get(target, {})
            if not isinstance(row, dict) or row.get('public_key') != key:
                continue
            endpoint, at = address(row.get('endpoint')), row.get('at')
            if endpoint and fresh(at, self.now):
                candidates.append((at, reporter, endpoint))
        if candidates:
            at, _, endpoint = min(candidates, key=lambda c: c[1])
            return dict(endpoint=endpoint, endpoint_source='p2p_agent', endpoint_seen_at=at)
        host = self.hosts.get(key, {})
        name, port = host.get('host'), host.get('port')
        if (isinstance(name, str) and re.fullmatch(gateway_host.NAME, name) and re.search('[A-Za-z]', name)
                and type(port) is int and 1 <= port <= 65535):
            resolved = gateway_host.addresses(name)
            if resolved and all(ipaddress.ip_address(ip).is_global for ip in resolved):
                return dict(endpoint='%s:%d' % (name, port), endpoint_source='ddns', endpoint_seen_at=None)
        return {}


def wg_snapshot(peer_issue, interface):
    with _WG_LOCK:
        at, rows = _WG_CACHE.get(interface, (0, {}))
        if time.monotonic() - at >= 2:
            try:
                rows = peer_issue.traffic(interface)
            except (OSError, ValueError, subprocess.SubprocessError):
                rows = {}
            _WG_CACHE[interface] = (time.monotonic(), rows)
        return rows


def report_revision():
    """Wake subscribers only when usable endpoints change, not on every report."""
    now = int(time.time())
    rows = []
    for reporter, report in reports().items():
        if not isinstance(report, dict):
            continue
        if 'endpoint_evidence' in report:
            rows.append((reporter, report.get('reporter_key'), '', '', '', False))
        for target, row in (report.get('endpoint_evidence') or {}).items():
            if isinstance(row, dict):
                rows.append((reporter, report.get('reporter_key'), target, row.get('public_key'),
                             row.get('endpoint'), fresh(row.get('at'), now)))
    return hash(repr(sorted(rows)))


def catalog(data=None):
    """Read identities and grants together. All observations are checked again on every selection."""
    import peer_issue
    try:
        with closing(db_readonly()) as con:
            identities = dict(con.execute("""SELECT g.wg_ip,g.public_key FROM gateways g JOIN wg_peer_registry r
                ON r.wg_ip=g.wg_ip AND r.public_key=g.public_key WHERE r.active=1"""))
            grants = {(a, b) for a, b in con.execute("""SELECT p.gateway_ip,p.client_ip FROM gateway_peers p
                JOIN gateways g ON g.wg_ip=p.client_ip WHERE p.enabled=1 AND NOT EXISTS
                (SELECT 1 FROM gateway_peer_denials d WHERE d.gateway_ip=p.gateway_ip AND d.peer_public_key=g.public_key)""")
                      if a in identities and b in identities}
        try:
            direct = wg_snapshot(peer_issue, data['interface']) if data and data.get('interface') else {}
        except (OSError, ValueError, subprocess.SubprocessError):
            direct = {}
        lans = peer_issue.lans()[0] if data and data.get('interface') else {}
    except (OSError, ValueError, KeyError, sqlite3.Error):
        return Catalog(int(time.time()), {}, set(), {}, {})
    return Catalog(int(time.time()), identities, grants, direct, reports(), (data or {}).get('gateway_hosts'), lans)
