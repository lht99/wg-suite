"""This computer only uses the VPN: the Controller decides its peers and the tunnel follows by itself.

The tunnel file is an ordinary WireGuard configuration with the VPS and every gateway that this computer
may use. The Controller is asked for it every few seconds, signed with a key that is good for nothing
else. A new address of a gateway is set on the running tunnel; other routes, DNS or IP need a restart of
the tunnel, about two seconds. When the VPS cannot be reached through the tunnel it is asked at its
public address, so a locked or deleted device and a moved VPS are noticed as well.

When this device may use the VPS as a fallback and the chosen exit is a gateway behind NAT, a dead direct way (no
traffic and no handshake, confirmed by a probe out to 1.1.1.1/8.8.8.8) moves the Internet to the VPS peer by itself,
and it returns to the gateway once the direct way handshakes again.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time

import keep
import nas_install
import nas_password
import nas_wake
import nas_pair
import nas_update
from flow import transfer
from nas_interfaces import READER
import store
import suite
import wg_tunnel
from flow import note_link, peer_link, wall_stamp
from nas_link_activity import Bidirectional
import route_probe
import peer_checks
from modules.wg_dump import dump
from modules.peer_health import RxActivity
from modules.planner import compare_peer
from modules import sync_state, gateway_fallback, p2p_links

if sync_state.SINK is None:
    sync_state.SINK = lambda *args: store.record_event(sync_state.describe(*args))
from version import VERSION, newer

AVAILABLE = os.name == 'nt'
FILE = 'client.json'
EVERY, OUTSIDE_AFTER, TRIAL, PAUSE, LOOK_EVERY = 5, 3, 120, 300, 60
PROOF, NEAR_AGAIN = 15, 600  # Seconds to see that the way inside the LAN works, and until it is tried again.
# Failover of the Internet to the VPS when the direct way to the exit gateway is proven dead. The checks are frequent,
# but the switch is made only on sustained evidence and never oftener than MIN_DWELL, so one lost packet cannot flap it.
EXIT_EVERY, RX_QUIET, RX_FRESH, HANDSHAKE_OLD, BACK_STABLE, MIN_DWELL = 4, 9, 6, 150, 20, 15
RUNNING = {}
route_worker = route_probe.Worker()
BESIDE = lambda name: {}  # Windows: how to reach the Internet without this tunnel, see win_routes.beside.
RDP = lambda: {}  # Windows: what the Controller hears about Remote Desktop.
LET_IN = lambda name, network, on: False  # Windows Firewall: other devices of the VPN may connect to this computer.
HOST = r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?'
MOST_ROUTES = 50  # Manual routes a client may keep.


def route_network(text):
    """A network a user typed for a manual route, or ValueError with a friendly line."""
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        raise ValueError('“%s” không phải IP hoặc dải mạng. Ví dụ 11.11.11.11 hoặc 11.11.11.0/24.' % str(text).strip()[:60]) from None
    if net.version != 4:
        raise ValueError('Chỉ hỗ trợ IPv4.')
    return net


def checked(config):
    """A configuration from the Controller, or ValueError. It ends up in a file for WireGuard."""
    address, network = ipaddress.IPv4Address(config['address']), ipaddress.IPv4Network(config['network'])
    if address not in network or not isinstance(config['peers'], list) or not 1 <= len(config['peers']) <= 64:
        raise ValueError('IP %s hoặc danh sách peer không đúng' % address)
    dns, peers, seen = str(config.get('dns') or ''), [], set()
    fallback = str(config.get('dns_fallback') or '')
    for value in (dns, fallback):
        if value:
            try:
                ipaddress.ip_address(value)
            except ValueError:
                raise ValueError('DNS không phải địa chỉ IP') from None
    if fallback == dns:
        fallback = ''  # Legacy configs may have copied the primary into the new optional field.
    for peer in config['peers']:
        nets = [str(ipaddress.ip_network(n)) for n in peer['allowed_ips']]
        host, _, port = str(peer['endpoint']).rpartition(':')
        twice = seen & {peer['public_key'], *nets}
        if twice:
            raise ValueError('%s nằm ở hai peer' % sorted(twice)[0])
        empty = peer['endpoint'] == '' and peer.get('endpoint_source') == 'relay'
        valid_endpoint = bool(re.fullmatch(HOST + r'|\[[0-9A-Fa-f:]+\]', host) and re.fullmatch('[0-9]{1,5}', port))
        if (not wg_tunnel.valid_key(peer['public_key']) or not nets or not (empty or valid_endpoint)
                or type(peer['keepalive']) is not int or not 0 <= peer['keepalive'] <= 120):
            raise ValueError('khóa, địa chỉ hoặc dải mạng của peer %s không đúng' % str(peer.get('wg_ip'))[:15])
        seen |= {peer['public_key'], *nets}
        peers.append({'public_key': peer['public_key'], 'endpoint': peer['endpoint'], 'allowed_ips': nets, 'keepalive': peer['keepalive'],
                      'endpoint_source': peer.get('endpoint_source') if peer.get('endpoint_source') in ('handshake_vps', 'p2p_agent', 'lan', 'ddns', 'relay') else None,
                      'live': peer.get('live') is not False, 'internet': peer.get('internet') is True, 'wg_ip': str(ipaddress.IPv4Address(peer['wg_ip'])), 'label': str(peer.get('label') or '')[:80],
                      'lan': [str(a) for a in inside(peer)], 'lan_port': peer['lan_port'] if inside(peer) else 0})
    return {'address': str(address), 'network': str(network), 'label': str(config.get('label') or '')[:80], 'dns': dns, 'dns_fallback': fallback, 'peers': peers,
            'failover': config.get('failover') is True, 'backup_exits': [p['wg_ip'] for p in peers if not p['internet'] and p['wg_ip'] in (config.get('backup_exits') or [])][:8],
            'missing': [str(m)[:15] for m in config.get('missing', [])][:64]}


def inside(peer):
    """The addresses of a gateway in its own LAN, from a Controller of version 118."""
    try:
        port, found = peer.get('lan_port'), [ipaddress.IPv4Interface(a) for a in (peer.get('lan') or [])[:8]]
    except (ValueError, TypeError):
        return []
    return found if type(port) is int and 1 <= port <= 65535 else []


def text(private, config):
    dns = ', '.join(x for x in (config.get('dns'), config.get('dns_fallback')) if x)
    lines = ['[Interface]', 'PrivateKey = ' + private, 'Address = %s/32' % config['address'], *(['ListenPort = %d' % config['listen']] if config.get('listen') else []), *(['DNS = ' + dns] if dns else []), 'MTU = 1420']
    for p in config['peers']:
        lines += ['', '[Peer]', 'PublicKey = ' + p['public_key'], *(['Endpoint = ' + p['endpoint']] if p['endpoint'] else []), 'AllowedIPs = ' + ', '.join(p['allowed_ips']), 'PersistentKeepalive = %d' % p['keepalive']]
    return '\n'.join(lines) + '\n'


def routes(config):
    return [ipaddress.ip_network(n) for p in config['peers'] for n in p['allowed_ips']]


def covered(some, others):
    return all(any(a.version == b.version and a.subnet_of(b) for b in others) for a in some)


def needs_restart(old, new):
    """Windows makes routes and DNS when the tunnel starts; everything else can be changed while it runs."""
    return (old['address'], old['dns'], old.get('listen')) != (new['address'], new['dns'], new.get('listen')) or not covered(routes(new), routes(old)) or not covered(routes(old), routes(new))


def commands(name, old, new):
    """`wg set` commands from one configuration to the other. A route is taken by the last peer that asks for it."""
    before, after = {p['public_key']: p for p in old['peers']}, {p['public_key']: p for p in new['peers']}
    result = [['wg', 'set', name, 'peer', key, 'remove'] for key in before if key not in after]
    for key, p in after.items():
        was, words = before.get(key, {}), []
        if p['endpoint'] and p['endpoint'] != was.get('endpoint'):
            words += ['endpoint', p['endpoint']]
        if p['allowed_ips'] != was.get('allowed_ips'):
            words += ['allowed-ips', ','.join(p['allowed_ips'])]
        if p['keepalive'] != was.get('keepalive'):
            words += ['persistent-keepalive', str(p['keepalive'])]
        if words:
            result.append(['wg', 'set', name, 'peer', key] + words)
    return result


def signed(body, key):
    return hmac.new(key.encode(), json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode(), hashlib.sha256).hexdigest()


def connects(address, port=443):
    try:
        socket.create_connection((address, port), 4).close()
        return True
    except OSError:
        return False


def resolves(server):
    """Whether this DNS server answers a question about example.com; any answer counts."""
    number = secrets.token_bytes(2)
    question = number + bytes.fromhex('01000001000000000000') + b'\x07example\x03com\x00' + bytes.fromhex('00010001')
    for _ in range(3):  # A datagram may be lost.
        try:
            with socket.socket(socket.AF_INET6 if ':' in server else socket.AF_INET, socket.SOCK_DGRAM) as link:
                link.settimeout(2)
                link.connect((server, 53))
                link.send(question)
                if link.recv(600)[:2] == number:
                    return True
        except OSError:
            pass
    return False


def internet(config, live, now, connects=connects, resolves=resolves):
    """'' when the Internet works through the tunnel or is not meant to go there, else which part does not."""
    peer = next((p for p in config['peers'] if '0.0.0.0/0' in p['allowed_ips']), None)
    if peer is None:
        return ''
    name = '%s (%s)' % (peer['label'], peer['wg_ip']) if peer['label'] else peer['wg_ip']
    if connects('1.1.1.1') or connects('8.8.8.8'):
        servers = [x for x in (config.get('dns'), config.get('dns_fallback')) if x]
        if not servers or any(resolves(server) for server in servers):
            return ''
        return 'Đi được ra Internet qua %s nhưng DNS chính và dự phòng không trả lời.' % name
    if not 0 <= now - live.get(peer['public_key'], {}).get('latest_handshake', 0) <= 180:
        return 'Chưa bắt tay được với %s, là máy mang Internet của máy này.' % name
    return 'Đã bắt tay với %s nhưng máy đó không chuyển ra Internet. Mở trang agent ở đó, xem Tổng quan, mục Chia sẻ Internet hoặc rule forward và NAT.' % name


def path_of(name):
    return store.ROOT / name / FILE


def load(name):
    return keep.unpack(json.loads(suite.read_text(path_of(name))))


def names():
    return [i for i in (store.manager() or {}).get('clients', []) if path_of(i).is_file()]


class Client(threading.Thread):
    """One tunnel. `data`: private, key, vps_ip, vps (public key), host, port, on, config."""
    def __init__(self, name, request=nas_pair.request_controller, log=print):
        super().__init__(daemon=True)
        self.label, self.request = name, request
        self.log = lambda line: log('[%s] %s' % (name, line), flush=True)
        self.data, self.lock, self.stopping, self.wake = load(name), threading.RLock(), threading.Event(), threading.Event()
        self.state, self.message, self.heard, self.failures = self.data.get('held') or 'starting', '', 0, 0
        self.using = ''  # The configuration that runs now, as the Controller calls it.
        self.version = ''  # Of the last answer.
        self.controller_version = ''  # The Controller's own software version, for the update check.
        self.update_channel = 'stable'
        self.link_activity = Bidirectional()
        self.endpoint_rx, self.pending_endpoints = RxActivity(), False
        self.near = {}  # Public key -> how it goes with the way to that gateway inside the LAN.
        self.internet, self.looked = '', time.monotonic() - LOOK_EVERY + 10  # First after the first handshakes.
        self.dns_active = self.data['config'].get('dns') or self.data['config'].get('dns_fallback') or ''
        self.dns_failures, self.dns_recoveries = 0, 0
        self.dns_status = ''
        self.base = self.data['config']  # The configuration as the Controller gave it, before any local failover.
        self.failover, self.failover_at, self.failover_why, self.failover_hs, self.direct_ok = False, 0, '', 0, 0
        self.exit_key, self.exit_ms = None, None

    # --- The tunnel
    def file(self):
        return store.ROOT / wg_tunnel.FOLDER / (self.label + '.conf')

    def save(self, **changes):
        self.data = dict(self.data, **changes)
        nas_install.write_record(path_of(self.label), keep.pack(self.data))

    def wanted(self):
        """Off when the user switched it off, and when the Controller locked or deleted this device:
        a dead tunnel that carries the Internet would cut this computer off."""
        return self.data['on'] and self.state not in ('paused', 'gone')

    def up(self):
        if self.label not in wg_tunnel.interfaces():
            wg_tunnel.quick('up', self.file())
            READER.discovered_at = None

    def down(self):
        if self.label in wg_tunnel.interfaces():
            wg_tunnel.quick('down', self.file())
            READER.discovered_at = None

    def use(self, base):
        with self.lock:
            return self._use(base)

    def _use(self, base):
        """Change the file and the tunnel to the Controller's configuration, with any local failover applied to it.
        The earlier configuration comes back if WireGuard refuses the new one."""
        self.base, old = base, self.data['config']
        known = {p['public_key']: p['endpoint'] for p in old['peers']}
        new = self._effective(base)
        new = dict(new, peers=[p if p['live'] else dict(p, endpoint=known.get(p['public_key'], p['endpoint'])) for p in new['peers']])
        self.pending_endpoints = False
        protected = [p for p in new['peers'] if p.get('endpoint_source') and p['public_key'] in known
                     and p['endpoint'] != known[p['public_key']]]
        if protected and self.label in wg_tunnel.interfaces():
            try:
                current = self.endpoint_rx.annotate(dump(self.label))
            except (OSError, ValueError, subprocess.SubprocessError):
                current = {}
            peers = []
            for p in new['peers']:
                key = p['public_key']
                if p in protected and key in current:
                    wanted = dict(endpoint=p['endpoint'], allowed_ips=','.join(p['allowed_ips']), persistent_keepalive=p['keepalive'])
                    if 'endpoint' not in compare_peer(current[key], wanted):
                        p = dict(p, endpoint=known[key])
                        self.pending_endpoints = True
                elif p in protected and key not in current:
                    p = dict(p, endpoint=known[key])
                    self.pending_endpoints = True
                peers.append(p)
            new = dict(new, peers=peers)
        if new == old:
            return
        same = text('', old) == text('', new)
        if not same:
            running = self.label in wg_tunnel.interfaces()
            keep.write_tunnel(self.file(), text(self.data['private'], new))
            try:
                if running and needs_restart(old, new):
                    wg_tunnel.quick('down', self.file())
                    wg_tunnel.quick('up', self.file())
                elif running:
                    for command in commands(self.label, old, new):
                        subprocess.run(command, capture_output=True, text=True, timeout=15, check=True)
            except (OSError, ValueError, subprocess.SubprocessError):
                keep.write_tunnel(self.file(), text(self.data['private'], old))
                if running:
                    if self.label in wg_tunnel.interfaces():
                        wg_tunnel.quick('down', self.file())
                    wg_tunnel.quick('up', self.file())
                raise
            READER.discovered_at = None
            self.tell(old, new)
        self.save(config=new)

    def tell(self, old, new):
        before, after = {p['public_key']: p for p in old['peers']}, {p['public_key']: p for p in new['peers']}
        named = lambda p: p['label'] or p['wg_ip']
        if old['address'] != new['address']:
            self.log('IP đổi từ %s sang %s' % (old['address'], new['address']))
        for key, p in after.items():
            if key not in before:
                self.log('THÀNH CÔNG: đã thêm peer %s · %s' % (named(p), ', '.join(p['allowed_ips'])))
            elif p['allowed_ips'] != before[key]['allowed_ips']:
                self.log('THÀNH CÔNG: các dải đi qua %s nay là %s' % (named(p), ', '.join(p['allowed_ips'])))
            elif p['endpoint'] != before[key]['endpoint']:
                self.log('Peer %s đổi địa chỉ kết nối' % named(p))
        for key in before.keys() - after.keys():
            self.log('Đã gỡ peer %s' % named(before[key]))

    # --- The Controller
    def ask(self, host, port, outside=False):
        """A verified answer, or None. `outside`: at the public address, also when a dead tunnel carries the Internet."""
        body = {'cmd': 'client_config_v1', 'endpoint_v': 1, 'public_key': wg_tunnel.public_key(self.data['private']), 'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), 'using': self.using, 'problem': self.message[:200] if self.state == 'error' else '', 'internet': self.internet, 'exit': self.exit_name(), 'exit_ms': getattr(self, 'exit_ms', None), 'exit_why': self.failover_why, 'dns_active': self.dns_active, 'dns_status': self.dns_status, 'agent_version': VERSION, 'page': {**nas_password.report(), **RDP()}}
        reply = self.request(dict(body, signature=signed(body, self.data['key'])), host, port, secret=self.data['key'], label=body['public_key'], **(BESIDE(self.label) if outside else {'timeout': 4}))
        answer = reply.get('answer') if isinstance(reply, dict) else None
        good = signed({'protocol': 'client-config-v1', 'nonce': body['nonce'], 'answer': answer}, self.data['key'])
        return answer if isinstance(answer, dict) and hmac.compare_digest(str(reply.get('mac')).encode(), good.encode()) else None

    def follow(self, order):
        """The Controller is on another VPS now. Stay there only when it answers; otherwise go back and try again later."""
        host, port, udp = order.get('host'), order.get('port'), order.get('udp')
        if not isinstance(host, str) or not re.fullmatch(HOST, host) or any(type(n) is not int or not 1 <= n <= 65535 for n in (port, udp)):
            raise ValueError('move')
        if time.time() < self.data.get('retry', 0):
            return
        before, there = {k: self.data[k] for k in ('host', 'port', 'config')}, '%s:%d' % (host, udp)
        self.log('Đang đổi Controller: sang %s' % there)
        config = dict(before['config'], peers=[dict(p, endpoint=there) if p['public_key'] == self.data['vps'] else p for p in before['config']['peers']])
        self.use(config)
        end = time.monotonic() + TRIAL
        while time.monotonic() < end and not self.stopping.is_set():
            for where in (*([self.data['vps_ip']] if self.wanted() else []), host):
                answer = self.ask(where, port, where == host)
                if answer and answer.get('state') != 'moved':
                    self.save(host=host, port=port)
                    self.log('Đã đổi Controller sang %s' % there)
                    return self.take(answer)
            self.stopping.wait(EVERY)
        self.use(before['config'])
        self.save(retry=time.time() + PAUSE)
        self.log('Chưa sang được VPS mới, đã quay về địa chỉ cũ và sẽ thử lại sau 5 phút')

    def take(self, answer):
        state = answer.get('state')
        if state == 'moved':
            return self.follow(answer.get('move') or {})
        if state in ('paused', 'gone'):
            if self.state != state:
                self.log({'paused': 'Controller đang tạm khóa máy này, đã tắt VPN', 'gone': 'Máy này đã bị xóa trên Controller, đã tắt VPN'}[state])
                self.save(held=state)  # Also after a restart of the computer.
            self.state, self.message = state, ''
            return self.down()
        if state != 'ok':
            raise ValueError('state')
        config, host, port = checked(answer['config']), answer['host'], answer['port']
        if not re.fullmatch(HOST, host) or type(port) is not int or not 1 <= port <= 65535 or not any(p['public_key'] == self.data['vps'] for p in config['peers']):
            raise ValueError('address of the VPS')
        self.use(config)
        self.using = str(answer.get('shape') or '')[:64]
        if self.data.get('held'):
            self.save(held='')
            self.log('Controller đã cho máy này dùng lại, đang bật VPN')
            self.wake.set()
        if (host, port) != (self.data['host'], self.data['port']):
            self.save(host=host, port=port)
        self.state, self.message = 'ok', ''

    def tick(self):
        with self.lock:
            if self.wanted():
                self.up()
            tunnel = self.wanted() and self.data['vps_ip']
            answer = self.ask(tunnel, self.data['port']) if tunnel else None
            self.failures = 0 if answer else self.failures + 1
            if answer is None:  # At once: with another address of its own this computer is no longer heard inside the tunnel.
                answer = self.ask(self.data['host'], self.data['port'], True)
            if answer is None:
                if self.state not in ('paused', 'gone') and (not tunnel or self.failures >= OUTSIDE_AFTER):
                    self.state, self.message = 'lost', 'Chưa hỏi được VPS. Tunnel vẫn dùng cấu hình gần nhất.'
                return
            self.heard = time.time()
            for line in (nas_password.heard(answer, self.data['key']), nas_password.wanted(answer, self.label) if answer.get('state') == 'ok' else ''):
                if line:
                    self.log(line)
            self.controller_version = str(answer.get('controller_version') or '')[:16] if tunnel else ''
            self.update_channel = answer.get('update_channel') if answer.get('update_channel') in ('beta', 'stable') else 'stable'
            self.take(answer)
            self.version = str(answer.get('version') or '')[:64] if tunnel else ''

    def news(self):
        """One held question through the tunnel: the Controller answers when something changed for this computer. Outside the
        lock, so that the page is never kept waiting. Returns the seconds to pause."""
        known, host = self.version, self.data['vps_ip']
        if not known or self.state != 'ok' or not self.wanted() or not host:
            return 1
        body = {'cmd': 'client_wait_v1', 'endpoint_v': 1, 'public_key': wg_tunnel.public_key(self.data['private']), 'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), 'version': known, 'diag_v': 1}
        body.update(sync_v=2, ping_v=1, ping_live_v=1, checks_v=1, relay_v=1, sync_report=sync_state.report(body['public_key']))
        body.update(p2p_links.report(self.label, self.base['network'], body['public_key']))
        reply = self.request(dict(body, signature=signed(body, self.data['key'])), host, self.data['port'], 35, secret=self.data['key'], label=body['public_key'])
        if not isinstance(reply, dict) or reply.get('status') != 'ok' or not isinstance(reply.get('version'), str) or reply.get('busy'):
            return 10  # The usual question goes on.
        def send(job, result):
            report = {'cmd': 'client_route_result_v1', 'public_key': body['public_key'],
                      'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), 'job': job, 'result': result}
            self.request(dict(report, signature=signed(report, self.data['key'])), host, self.data['port'], 35,
                         secret=self.data['key'], label=body['public_key'])
        peer_checks.accept(reply.get('peer_check'), self.data['key'], self.data['config']['address'], body['nonce'], send)
        route_worker.accept(reply.get('diagnostics'), self.data['key'], self.data['config']['address'], body['nonce'], send)
        if reply['version'] != known:
            self.wake.set()
            return 1  # Until the answer was taken; then the next question names it.
        return 0.05

    def update_part(self, offset):
        """One signed part of the Windows package from the Controller, verified. Authenticated with this computer's
        own key, exactly like asking for its configuration. Raises nas_update.Failed on any trouble."""
        key, host = self.data['key'], self.data.get('vps_ip') or self.data['host']
        body = {'cmd': 'client_update_v1', 'public_key': wg_tunnel.public_key(self.data['private']), 'timestamp': int(time.time()),
                'nonce': secrets.token_hex(16), 'package': 'windows', 'offset': offset, 'version': self.controller_version}
        reply = self.request(dict(body, signature=signed(body, key)), host, self.data['port'], 60, secret=key, label=body['public_key'])
        if not isinstance(reply, dict) or reply.get('status') != 'ok':
            raise nas_update.Failed('Controller không gửi được gói cập nhật.')
        answer = {k: reply.get(k) for k in ('version', 'size', 'sha256', 'offset', 'data')}
        good = signed({'protocol': 'client-update-v1', 'nonce': body['nonce'], 'answer': answer}, key)
        if not hmac.compare_digest(str(reply.get('mac')).encode(), good.encode()):
            raise nas_update.Failed('Gói cập nhật không đúng chữ ký của Controller.')
        if type(answer['size']) is not int or not 0 < answer['size'] <= nas_update.LIMIT or answer['offset'] != offset or not newer(str(answer['version'] or '')):
            raise nas_update.Failed('Controller không có bản mới hơn.')
        return answer

    def nearby(self, now=time.monotonic):
        """At home the gateway is in the same LAN. Many routers do not lead back to their own public address, so the
        gateway is then called at its address in the LAN. Another LAN may use the same numbers: only an answer counts, and
        without one the public address is used again."""
        if self.state not in ('ok', 'lost') or not self.wanted() or not any(p.get('lan') for p in self.data['config']['peers']):
            return self.near.clear()
        tunnels = set(wg_tunnel.interfaces())
        if self.label not in tunnels:
            return self.near.clear()
        here, live, moment = nas_wake.networks(tunnels), dump(self.label), now()
        for p in self.data['config']['peers']:
            key, was, seen = p['public_key'], self.near.get(p['public_key']), live.get(p['public_key'])
            spot = next(('%s:%d' % (a.ip, p['lan_port']) for a in inside(p) if any(a.network == h.network and a.ip != h.ip for h in here)), '')
            name = p['label'] or p['wg_ip']

            def go(endpoint):
                if endpoint:
                    subprocess.run(['wg', 'set', self.label, 'peer', key, 'endpoint', endpoint], capture_output=True, text=True, timeout=15, check=True)
            if seen is None:
                self.near.pop(key, None)
            elif was and was['spot'] != spot:  # Another network now.
                self.near.pop(key)
                if was['state'] != 'off':
                    go(p['endpoint'])
                    self.log('Đã ra khỏi mạng của %s, nối lại qua địa chỉ public' % name)
                self.wake.set()
            elif not spot:
                continue
            elif was is None or was['state'] == 'off' and moment >= was['until']:
                go(spot)
                self.near[key] = {'state': 'trying', 'spot': spot, 'at': moment, 'rx': seen['transfer_rx']}
            elif was['state'] == 'trying':
                # What still comes from the public address leads WireGuard back there, so the endpoint tells which way answers.
                if seen['endpoint'] == spot and seen['transfer_rx'] > was['rx'] and moment - was['at'] >= 3:
                    was['state'] = 'lan'
                    self.log('THÀNH CÔNG: đang ở cùng mạng với %s, nối thẳng tới %s' % (name, spot))
                elif moment - was['at'] > PROOF:
                    go(p['endpoint'])
                    self.near[key] = {'state': 'off', 'spot': spot, 'until': moment + NEAR_AGAIN}
            elif was['state'] == 'lan':
                if time.time() - seen['latest_handshake'] > 180:
                    go(p['endpoint'])
                    self.near[key] = {'state': 'off', 'spot': spot, 'until': moment + PROOF}
                    self.log('%s không còn trả lời trong mạng này, thử lại qua địa chỉ public' % name)
                elif seen['endpoint'] != spot:
                    go(spot)

    def listen(self):
        while not self.stopping.is_set():
            try:
                pause = self.news()
            except Exception:
                pause = 10
            self.stopping.wait(pause)

    def look(self):
        """A handshake does not prove that the Internet works. Beside the loop, because a dead way takes seconds."""
        if time.monotonic() - self.looked < LOOK_EVERY:
            return
        self.looked = time.monotonic()

        def check():
            config = self.data['config']
            try:
                primary, fallback = config.get('dns', ''), config.get('dns_fallback', '')
                if primary:
                    primary_ok = resolves(primary)
                    fallback_ok = resolves(fallback) if fallback else False
                    if not primary_ok:
                        self.dns_failures += 1
                        self.dns_recoveries = 0
                        if self.dns_failures >= 3 and fallback_ok and self.dns_active != fallback:
                            self.dns_active = fallback
                            self.dns_status = 'Đang dùng DNS dự phòng %s vì DNS chính %s không phản hồi' % (fallback, primary)
                            self.log(self.dns_status)
                    else:
                        self.dns_failures = 0
                        self.dns_recoveries += 1
                        if self.dns_active == fallback and self.dns_recoveries >= 3:
                            self.dns_active = primary
                            self.dns_status = 'Đã quay về DNS chính %s' % primary
                            self.log(self.dns_status)
                    if not primary_ok and not fallback_ok:
                        self.dns_status = 'DNS chính và dự phòng không phản hồi; giữ nguyên đường hầm'
                else:
                    self.dns_active = fallback
                def check_exit(address):
                    if not connects(address):
                        return False
                    path = route_probe.exit_route(address, windows=os.name == 'nt')
                    if path.get('exit_peer') and config == self.data['config'] and self.wanted():
                        note_link(config['address'], path['exit_peer'], time.time(), 'internet')
                    return True
                found = internet(config, dump(self.label), time.time(), connects=check_exit) if self.wanted() else ''
            except (OSError, ValueError, subprocess.SubprocessError):
                return
            if config != self.data['config'] or not self.wanted():
                found = ''  # It changed meanwhile; the next look tells.
            if found != self.internet:
                self.log('LỖI: ' + found if found else 'THÀNH CÔNG: đã có Internet qua VPN')
            self.internet = found
        threading.Thread(target=check, daemon=True).start()

    # --- Failover of the Internet to the VPS when the direct way to the exit gateway dies
    def _effective(self, base):
        """`base` is the Controller's configuration; apply any local failover, manual routes and the local WireGuard port
        on top of it, so a sync from the Controller never erases them."""
        config = self._with_manual(self._with_failover(base))
        port = self.data.get('listen_port')
        return dict(config, listen=port) if port else config

    def _with_manual(self, config):
        """Add each saved manual route to its chosen peer and take that range off every other peer, so the last peer to
        ask for a range wins. A route whose peer is not in the configuration (no permission) is left out here and shown
        as such on the page."""
        routes = self.data.get('manual') or []
        present = {p['public_key'] for p in config['peers']}
        add = {}
        for r in routes:
            if r['key'] in present:
                add.setdefault(r['key'], []).append(r['network'])
        if not add:
            return config
        moving = {n for nets in add.values() for n in nets}
        peers = []
        for p in config['peers']:
            allowed = [n for n in p['allowed_ips'] if n not in moving]
            if p['public_key'] in add:
                allowed = list(dict.fromkeys(allowed + add[p['public_key']]))
            peers.append(dict(p, allowed_ips=allowed) if allowed != p['allowed_ips'] else p)
        return dict(config, peers=peers)

    def _with_failover(self, base):
        """While failing over, the Internet ranges move from the exit gateway
        to the VPS peer, and the gateway keeps only its own /32 so the direct punch goes on and can be seen to recover."""
        if not (self.failover and base.get('failover')):
            return base
        gw, vps = self._exit_gateway(base), next((p for p in base['peers'] if p['public_key'] == self.data.get('vps')), None)
        if gw is None or vps is None:
            return base
        target = next((p for p in gateway_fallback.allowed(base) if p['public_key'] == getattr(self, 'exit_key', None)), vps)
        keep_gw = [gw['wg_ip'] + '/32']
        moved = [n for n in gw['allowed_ips'] if n not in keep_gw]
        peers = [dict(p, allowed_ips=keep_gw) if p['public_key'] == gw['public_key']
                 else dict(p, allowed_ips=list(dict.fromkeys(p['allowed_ips'] + moved))) if p['public_key'] == target['public_key']
                 else p for p in base['peers']]
        return dict(base, peers=peers)

    def _exit_gateway(self, base):
        """The gateway that carries the Internet directly, when this device may fall back to the VPS and is not already
        on it; else None."""
        vps_key = self.data.get('vps')
        if not base.get('failover') or not any(p['public_key'] == vps_key for p in base['peers']):
            return None
        return next((p for p in base['peers'] if p.get('internet') and '0.0.0.0/0' in p['allowed_ips'] and p['public_key'] != vps_key), None)

    def add_route(self, network, key):
        """A manual route to one of the peers the Controller gave this computer. A key not among them has no permission;
        refuse with a line. Saves and re-applies at once."""
        net = route_network(network)
        with self.lock:
            peers = {p['public_key']: p for p in self.base['peers']}
            if key not in peers:
                raise ValueError('Máy này không liên lạc với peer đó, hoặc chưa được Controller cho quyền. Chỉ chọn trong các peer đang có.')
            routes = self.data.get('manual') or []
            if any(r['network'] == str(net) for r in routes):
                raise ValueError('Dải %s đã có trong danh sách. Xóa dòng cũ trước nếu muốn đổi peer.' % net)
            if len(routes) >= MOST_ROUTES:
                raise ValueError('Tối đa %d route thủ công.' % MOST_ROUTES)
            if net.overlaps(ipaddress.ip_network(self.base['network'])):
                raise ValueError('Dải %s trùng với mạng VPN. Các máy trong VPN đã có đường đi sẵn.' % net)
            self.save(manual=routes + [{'network': str(net), 'key': key, 'wg_ip': peers[key]['wg_ip']}])
            self.use(self.base)
            return 'Đã làm: thêm route thủ công %s qua %s' % (net, peers[key]['wg_ip'])

    def remove_route(self, network):
        with self.lock:
            routes = self.data.get('manual') or []
            route = next((r for r in routes if r['network'] == str(network)), None)
            if route is None:
                raise ValueError('Route này không còn trong danh sách. Hãy tải lại trang.')
            self.save(manual=[r for r in routes if r != route])
            self.use(self.base)
            return 'Đã làm: xóa route thủ công %s qua %s' % (route['network'], route['wg_ip'])

    def routes_view(self):
        """For the page: each manual route with where it goes and whether it is in force, plus the peers to choose from."""
        present = {p['public_key']: p for p in self.base['peers']}
        rows = [{'network': r['network'], 'wg_ip': r['wg_ip'], 'peer': (present[r['key']]['label'] if present.get(r['key']) and present[r['key']]['label'] else r['wg_ip']),
                 'state': 'on' if r['key'] in present else 'gone'} for r in (self.data.get('manual') or [])]
        peers = [{'key': k, 'wg_ip': p['wg_ip'], 'label': p['label']} for k, p in sorted(present.items(), key=lambda i: ipaddress.ip_address(i[1]['wg_ip']))]
        return {'routes': rows, 'peers': peers}

    def set_listen_port(self, port):
        """Fix the WireGuard port of this client, or clear it with empty/0 to let WireGuard pick. Only here, never from
        the Controller. Re-applies at once; the tunnel restarts because the [Interface] changed."""
        with self.lock:
            text_value = str(port).strip()
            if text_value in ('', '0'):
                value = 0
            else:
                try:
                    value = int(text_value)
                except ValueError:
                    raise ValueError('Port phải là số từ 1024 đến 65535.') from None
                if not 1024 <= value <= 65535:
                    raise ValueError('Port phải là số từ 1024 đến 65535.')
            self.save(listen_port=value or None)
            self.use(self.base)
            return 'Đã làm: đặt port WireGuard %s' % (value or 'tự động')

    def watch(self):
        """Beside the loop: move the Internet to the VPS when the direct way to the exit gateway is proven dead, and back
        when it is proven alive again. The evidence is the real traffic from the gateway (its keepalive answers about
        twice a second), the WireGuard handshake age, and a probe out to 1.1.1.1/8.8.8.8 through the tunnel."""
        rx, grew = {}, {}
        while not self.stopping.is_set():
            self.stopping.wait(EXIT_EVERY)
            try:
                self.decide(rx, grew, time.monotonic())
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                pass

    def decide(self, rx, grew, moment):
        base = self.base
        gw = self._exit_gateway(base) if self.wanted() and self.label in wg_tunnel.interfaces() else None
        if gw is None:
            if self.failover:
                self.flip(False, None, '', moment)
            rx.clear()
            grew.clear()
            self._exit_checks = None
            return
        gateway_fallback.restore(self)
        gateway_fallback.decide(self, rx, grew, moment, dump(self.label), gw, BACK_STABLE, MIN_DWELL)

    def exit_name(self):
        if not self.failover:
            return ''
        key = getattr(self, 'exit_key', None)
        if not key or key == self.data.get('vps'):
            return 'vps'
        return next((p['wg_ip'] for p in gateway_fallback.allowed(self.base) if p['public_key'] == key), 'vps')

    def flip(self, on, gw, why, moment=None, target=None, ms=None):
        with self.lock:
            key = (target['public_key'] if target else self.data.get('vps')) if on else None
            if self.failover == on and getattr(self, 'exit_key', None) == key:
                return
            old = self.failover, self.failover_at, self.failover_why, self.direct_ok, getattr(self, 'exit_key', None), getattr(self, 'exit_ms', None)
            self.failover, self.failover_at, self.failover_why, self.direct_ok = on, time.monotonic() if moment is None else moment, why, 0
            self.exit_key, self.exit_ms = key, ms
            try:
                self.use(self.base)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                self.failover, self.failover_at, self.failover_why, self.direct_ok, self.exit_key, self.exit_ms = old
                self.log('Chưa đổi được đường ra Internet (%s)' % type(exc).__name__)
                return
            name = (target['label'] or target['wg_ip']) if target else 'VPS'
            if on:
                self.log('CẢNH BÁO: chuyển Internet qua %s%s · %s' % (name, ' · %s ms' % ms if ms is not None else '', why))
            elif gw:
                self.log('THÀNH CÔNG: Internet trở về gateway chính %s' % (gw['label'] or gw['wg_ip']))
        self.wake.set()

    def run(self):
        said = ''
        threading.Thread(target=self.listen, daemon=True).start()
        threading.Thread(target=self.watch, daemon=True).start()
        while not self.stopping.is_set():
            try:
                self.tick()
                said = ''
                self.look()
                try:
                    nas_update.client_auto(self, self.log)
                except Exception as exc:  # Auto-update must never stop the loop.
                    print('CLIENT AUTOUPDATE ERROR', type(exc).__name__, flush=True)
                with self.lock:
                    self.nearby()
                    if self.pending_endpoints:
                        self.use(self.base)
            except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
                self.state, self.message = 'error', str(exc) if isinstance(exc, wg_tunnel.Failed) else 'Cấu hình từ VPS chưa dùng được (%s).' % type(exc).__name__
                if self.message != said:
                    said = self.message
                    self.log(said)
            self.wake.wait(EVERY if self.state in ('ok', 'starting') else 30 if self.state in ('error', 'gone') else 10)
            self.wake.clear()

    def stop(self):
        self.stopping.set()
        self.wake.set()

    # --- The page
    def switch(self, on):
        with self.lock:
            self.save(on=on)
            if on:
                self.state = 'starting'
                self.up()
            else:
                self.down()
        self.log('Đã bật VPN' if on else 'Đã tắt VPN')
        self.wake.set()

    def let_in(self, on):
        with self.lock:
            if not LET_IN(self.label, self.data['config']['network'], on):
                raise wg_tunnel.Failed('Không đổi được Windows Firewall. Xem file log.')
            self.save(open=on)

    def view(self):
        data = self.data
        try:
            live = dump(self.label) if self.label in wg_tunnel.interfaces() else {}
        except (OSError, ValueError, subprocess.SubprocessError):
            live = {}
        now = time.time()
        moment = time.monotonic()
        self.link_activity.sample(live, moment)
        def peer_state(p):
            key = p['public_key']
            return peer_link(now, live.get(key, {}).get('latest_handshake'),
                             wall_stamp(now, moment, self.link_activity.activity.get(key)),
                             data['config']['address'], key, p['wg_ip'])
        exit_name = self.exit_name()
        exit_peer = next((p for p in self.base['peers'] if p['wg_ip'] == exit_name), None)
        if not self.failover:
            exit_peer = next((p for p in self.base['peers'] if '0.0.0.0/0' in p['allowed_ips']), None)
        exit_label = (exit_peer['label'] or exit_peer['wg_ip']) if exit_peer else 'VPS' if exit_name else ''
        return {'sync': sync_state.snapshot(wg_tunnel.public_key(data['private'])), 'state': self.state if data['on'] or self.state in ('paused', 'gone') else 'off', 'on': data['on'], 'message': self.message, 'internet': self.internet, 'failover': self.failover, 'failover_why': self.failover_why, 'exit_name': exit_label, 'exit_ms': getattr(self, 'exit_ms', None), 'open': bool(data.get('open')), 'host': data['host'], 'port': data['port'],
                'heard': int(now - self.heard) if self.heard else None, 'label': data['config']['label'], 'address': data['config']['address'], 'dns': data['config']['dns'], 'dns_fallback': data['config'].get('dns_fallback', ''), 'dns_active': self.dns_active, 'dns_status': self.dns_status, 'missing': data['config']['missing'], 'routes': self.routes_view(), 'listen_port': data.get('listen_port'),
                'update': nas_update.view(self.controller_version), 'auto_update': nas_update.auto_enabled(), 'auto_update_supported': nas_update.supported(), 'update_channel': self.update_channel, 'controller_version': self.controller_version,
                'peers': [{'name': p['label'] or p['wg_ip'], 'wg_ip': p['wg_ip'], 'internet': p['internet'] or '0.0.0.0/0' in p['allowed_ips'], 'allowed_ips': p['allowed_ips'], 'near': self.near.get(p['public_key'], {}).get('state') == 'lan',
                           'link': peer_state(p), 'connected': peer_state(p)['connected'],
                           'rx': live.get(p['public_key'], {}).get('transfer_rx', 0), 'tx': live.get(p['public_key'], {}).get('transfer_tx', 0)}
                          for p in data['config']['peers']]}


def flow():
    """{'interface address': counters} of every peer, for the live numbers of the page."""
    result = {}
    for name, client in list(RUNNING.items()):
        try:
            counted = transfer(name)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue  # Switched off.
        result.update({'%s %s' % (name, p['wg_ip']): counted[p['public_key']] for p in client.data['config']['peers'] if p['public_key'] in counted})
    return result


def start(name):
    RUNNING[name] = Client(name)
    RUNNING[name].start()


def hurry():
    """Something changed on the web page: the Controllers hear it now instead of at the next question."""
    for client in list(RUNNING.values()):
        client.wake.set()


def stop(name):
    client = RUNNING.pop(name, None)
    if client:
        client.stop()
        with client.lock:  # Not in the middle of a change.
            pass


def off():
    """Tunnels that must not be started again."""
    return {name for name, c in RUNNING.items() if not c.wanted()}


class Join:
    """Ask the VPS to let this computer in as a client. `free()` makes room by taking away the tunnel that this one
    replaces and returns a function that brings it back; `manage(name)` remembers the new one."""
    def __init__(self, host, port, manage, free=lambda: (lambda: None), request=nas_pair.request_controller):
        self.host, self.manage, self.free, self.private, self.result = host, manage, free, wg_tunnel.new_key(), {}
        self.pairing = nas_pair.Pairing(host, port, {'wg_ip': '', 'public_key': wg_tunnel.public_key(self.private)}, self.approved, request, want=True, client=True)
        self.start, self.cancelled = self.pairing.start, self.pairing.cancelled

    def view(self):
        return dict(self.pairing.view(), **self.result)

    def approved(self, answer):
        try:
            answer = json.loads(answer)
            tunnel, key = answer['tunnel'], answer['key']
            config, vps_ip, port = checked(tunnel['config']), str(ipaddress.IPv4Address(tunnel['vps_ip'])), tunnel['port']
            if not re.fullmatch('[0-9a-f]{64}', key) or type(port) is not int or not 1 <= port <= 65535 or config['peers'][0]['public_key'] != tunnel['public_key']:
                raise ValueError('khóa hoặc port của VPS không đúng')
        except (KeyError, TypeError, ValueError) as exc:
            reason = 'thiếu dữ liệu' if isinstance(exc, (KeyError, TypeError)) else str(exc)[:120]
            raise ValueError('VPS trả về cấu hình không hợp lệ: %s. Sửa thiết bị này trên Controller, hoặc xóa nó rồi gửi lại yêu cầu.' % reason) from None
        undo, path, made = self.free(), None, False
        try:
            network = ipaddress.ip_network(config['network'])
            clash = next(((o, n) for o, n in wg_tunnel.networks_in_use() if n.overlaps(network)), None)
            if clash and wg_tunnel.free_overlap(network):  # Clear a WireGuard leftover from a removed tunnel, then look again.
                clash = next(((o, n) for o, n in wg_tunnel.networks_in_use() if n.overlaps(network)), None)
            if clash:
                raise ValueError('Tunnel %s đang dùng dải %s của VPN này. Tắt (Deactivate) nó rồi gửi lại yêu cầu. Nếu đã tắt rồi, khởi động lại máy để xóa dấu vết cũ.' % (clash[0], clash[1]))
            taken = set(wg_tunnel.interfaces()) | set(wg_tunnel.saved(store.ROOT))
            name = next(n for n in wg_tunnel.NAMES if n not in taken)
            path, folder = store.ROOT / wg_tunnel.FOLDER / (name + '.conf'), store.ROOT / name
            keep.write_tunnel(path, text(self.private, config))
            wg_tunnel.quick('up', path)
            if folder.exists():
                folder.rename(store.ROOT / ('%s.old-%d' % (name, time.time())))
            folder.mkdir(mode=0o700)
            nas_install.write_record(folder / FILE, keep.pack({'private': self.private, 'key': key, 'vps_ip': vps_ip, 'vps': tunnel['public_key'], 'host': self.host, 'port': port, 'on': True, 'config': config}))
            READER.discovered_at = None
            self.manage(name)
            made = True
        finally:
            if not made:
                if path:
                    try:
                        if path.stem in wg_tunnel.interfaces():
                            wg_tunnel.quick('down', path)
                    except (OSError, ValueError, subprocess.SubprocessError):
                        pass
                    keep.remove_tunnel(path)
                undo()
        print('Đã vào VPN với IP %s, %d peer' % (config['address'], len(config['peers'])), flush=True)
        self.result = {'interface': name, 'wg_ip': config['address'], 'page': 0, 'client': True}
