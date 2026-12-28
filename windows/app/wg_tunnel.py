"""WireGuard interfaces made by this program: keys, creation, and creation again after a reboot.

Each one is an ordinary wg-quick file in <state>/wireguard, so it also works with wg-quick on the
host. Only these files are ever started or stopped here; interfaces of WGDashboard or of
/etc/wireguard are never touched.
"""
import base64
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess

import keep
from pairing_crypto import x25519
import wg_forward

FOLDER = 'wireguard'
FORWARD = '# wg-suite: forward'  # In the file: also keep the forwarding and NAT rules.
RELAY = '# wg-suite: relay'  # Also let devices reach each other through this machine.
NAMES = ['wgs%d' % n for n in range(10)]
NO_KERNEL = ('Không tạo được interface. '
             'Hãy cài WireGuard cho Windows từ wireguard.com rồi thử lại.')


class Failed(ValueError):
    """A message for the person at the web page. `made`: interfaces that were started all the same."""
    made = ()


def new_key():
    raw = bytearray(secrets.token_bytes(32))
    raw[0] &= 248
    raw[31] = raw[31] & 127 | 64
    return base64.b64encode(raw).decode()


def public_key(private):
    return base64.b64encode(x25519(base64.b64decode(private, validate=True))).decode()


def valid_key(value):
    try:
        return isinstance(value, str) and len(base64.b64decode(value, validate=True)) == 32
    except ValueError:
        return False


def run(*command, text=None):
    return subprocess.run(command, input=text, capture_output=True, text=True, timeout=30, check=True).stdout


def interfaces():
    return run('wg', 'show', 'interfaces').split()


def saved(folder):
    """{name: its file} of the interfaces made here."""
    return {p.stem: p for p in keep.tunnels(Path(folder) / FOLDER) if valid_name(p.stem)}


def valid_name(name):
    return isinstance(name, str) and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,14}', name))


def udp_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind(('0.0.0.0', port))
            return True
        except OSError:
            return False


def free_udp(first=51820):
    for port in range(first, first + 200):
        if udp_free(port):
            return port
    raise Failed('Không tìm được port UDP trống cho WireGuard.')


def text(address, private, listen_port, peers, forward=False):
    lines = ([FORWARD] if forward else []) + ['[Interface]', 'PrivateKey = ' + private, 'Address = ' + address, 'ListenPort = %d' % listen_port, 'MTU = 1420']
    for peer in peers:
        lines += ['', '[Peer]', 'PublicKey = ' + peer['public_key'], 'Endpoint = ' + peer['endpoint'],
                  'AllowedIPs = ' + peer['allowed_ips'], 'PersistentKeepalive = 25']
    return '\n'.join(lines) + '\n'


def network(path):
    address = re.search(r'^Address = (\S+)$', keep.read_tunnel(path), re.M)
    return ipaddress.ip_interface(address[1]).network if address else None


def forwarded(path):
    """The network whose traffic is passed on, or None if this interface does not want rules."""
    return network(path) if FORWARD in keep.read_tunnel(path).splitlines() else None


def relayed(path):
    """Whether devices reach each other through this interface; None where that is not possible."""
    if not wg_forward.RELAY or not forwarded(path):
        return None
    return RELAY in keep.read_tunnel(path).splitlines()


def set_relay(folder, name, on):
    path = saved(folder).get(name)
    if path is None or relayed(path) is None:
        raise Failed('Chỉ bật được trên interface do chương trình này tạo, có rule forward và NAT.')
    if on and wg_forward.enabled() is False:
        raise Failed('Máy này đang tắt chuyển tiếp gói tin (ip_forward) nên các máy chưa đi qua đây được. Hãy bật trong hệ điều hành rồi thử lại.')
    try:
        if on:
            wg_forward.ensure(name, network(path), True)
        else:
            wg_forward.remove(name, network(path), only_relay=True)
    except (OSError, subprocess.SubprocessError):
        raise Failed('Không đổi được rule của %s. Kiểm tra iptables của máy.' % name) from None
    lines = [l for l in keep.read_tunnel(path).splitlines() if l != RELAY]
    keep.write_tunnel(path, '\n'.join(([RELAY] if on else []) + lines) + '\n')


def rules_complete(folder, name):
    """True or False, or None when no rules are wanted or the firewall cannot be read."""
    path = saved(folder).get(name)
    network = path and forwarded(path)
    return wg_forward.complete(name, network, bool(relayed(path))) if network else None


def refused(folder, name):
    """What the system firewall blocks for an interface with rules, or None. See wg_forward.refused."""
    path = saved(folder).get(name)
    network = path and forwarded(path)
    return wg_forward.refused(name, network) if network else None


def quick(action, path):
    wg_forward.forget(path.stem)
    """wg-quick undoes a half-finished start by itself."""
    try:
        run('wg-quick', action, str(path))
    except (OSError, subprocess.SubprocessError) as exc:
        lines = [l for l in (getattr(exc, 'stderr', '') or '').splitlines() if l.strip() and not l.startswith('[#]')]
        raise Failed('wg-quick %s %s không thành công%s.' % (action, path.stem, ': ' + lines[-1][:150] if lines else '')) from None


def check_kernel():
    """Whether an interface can be made at all, before anyone is asked to approve one."""
    try:
        run('ip', 'link', 'add', 'dev', 'wgs-check', 'type', 'wireguard')
        run('ip', 'link', 'delete', 'dev', 'wgs-check')
    except (OSError, subprocess.SubprocessError):
        raise Failed(NO_KERNEL) from None


def networks_in_use():
    """Every IPv4 network that an interface of this machine already has."""
    found = []
    for link in json.loads(run('ip', '-j', '-4', 'address', 'show') or '[]'):
        for item in link.get('addr_info', ()):
            net = ipaddress.ip_interface('%s/%s' % (item['local'], item.get('prefixlen', 32))).network
            if not net.is_loopback:
                found.append((link.get('ifname', ''), net))
    return found


def suggest(folder):
    """A free name and address for a new interface."""
    taken, used = set(interfaces()) | set(saved(folder)), [net for _, net in networks_in_use()]
    free = (ipaddress.ip_network('10.%d.0.0/24' % n) for n in range(66, 100))
    network = next((n for n in free if not any(n.overlaps(u) for u in used)), None)
    return {'name': next((n for n in NAMES if n not in taken), ''), 'address': '%s/24' % network[1] if network else ''}


def create(folder, address, private='', listen_port=0, peers=(), name='', forward=False):
    """Write the file, then start it with wg-quick. `address` is like 10.8.0.1/24. Returns the name."""
    wanted = ipaddress.ip_interface(address)
    for other, net in networks_in_use():
        if net.overlaps(wanted.network):
            raise Failed('Dải %s trùng với %s đang có trên máy (%s).' % (wanted.network, other, net))
    taken = set(interfaces()) | set(saved(folder))
    if name and not valid_name(name):
        raise Failed('Tên interface chỉ gồm chữ không dấu, số, - và _, tối đa 15 ký tự.')
    if name in taken:
        raise Failed('Tên %s đã có interface dùng.' % name)
    name = name or next((n for n in NAMES if n not in taken), None)
    if name is None:
        raise Failed('Đã có quá nhiều interface do chương trình này tạo.')
    check_kernel()
    path = Path(folder) / FOLDER / (name + '.conf')
    listen = listen_port or free_udp()
    keep.write_tunnel(path, text(str(wanted), private or new_key(), listen, peers, forward))
    try:
        quick('up', path)
    except Failed:
        keep.remove_tunnel(path)
        raise
    port_changed(name, listen)  # On Windows: reserve the port now (not only at the next startup) and open the firewall.
    if forward:
        try:
            wg_forward.ensure(name, wanted.network)
        except (OSError, subprocess.SubprocessError):
            pass  # The page shows that the rules are missing, and restore() tries again.
    return name


def say(message):
    """A line for the log; the agent replaces this to also record it in the journal."""
    print(message, flush=True)


def reclaim_port(port):
    """Platform hook: try to make a held UDP port bindable again and keep it. On Windows this frees the port
    from the NAT service (which can grab a whole block after a reboot) and reserves it. Elsewhere it does nothing."""
    import win
    try:
        win.reclaim_port(port)
    except (OSError, subprocess.SubprocessError):
        pass


def bring_up(folder, name, path):
    """Start the interface. If its UDP port cannot be bound because something holds it (on Windows the NAT
    service often grabs a block of ports after a reboot), first try to reclaim that exact port; if it still
    cannot be had, move to a free one. change_port rewrites the file and, on Windows, reserves the new port;
    either way report() then tells the Controller the port in use."""
    try:
        quick('up', path)
    except Failed:
        port = listen_port(path)
        if not port or udp_free(port):
            raise  # Not a held-port problem; let the real reason through.
        reclaim_port(port)
        moved = None if udp_free(port) else free_udp()  # Got it back, or take a free one (freed by the reclaim).
        if moved:
            change_port(folder, name, moved)
        try:
            quick('down', path)  # Drop a stuck service / half-up interface so it re-reads the port.
        except Failed:
            pass
        quick('up', path)
        say('Cổng UDP %d của %s bị máy giữ mất; %s.'
            % (port, name, ('đã chuyển sang cổng %d và sẽ báo Controller' % moved) if moved else 'đã đòi lại và bật lại trên cổng cũ'))


def restore(folder, skip=()):
    """Start interfaces that are missing, for example after a reboot, and put back their rules. Returns the names started."""
    files = {name: path for name, path in saved(folder).items() if name not in skip}
    if not files:
        return []
    present, made, wrong = set(interfaces()), [], []
    for name, path in files.items():  # One that fails must not keep the others down.
        try:
            if name not in present:
                bring_up(folder, name, path)
                made.append(name)
            network = forwarded(path)
            if network:
                wg_forward.ensure(name, network, bool(relayed(path)))
        except Failed as exc:
            wrong.append(str(exc))
        except (OSError, subprocess.SubprocessError):
            wrong.append('Không bật được chia sẻ mạng cho %s.' % name)
    if wrong:
        failure = Failed(' '.join(wrong))
        failure.made = made
        raise failure
    return made


def checked(port, keepalive):
    """Values typed by the user."""
    values = []
    for value, label, low, high in ((port, 'Port WireGuard', 1024, 65535), (keepalive, 'Keepalive', 1, 120)):
        value = str(value).strip()
        if not value.isascii() or not value.isdigit() or not low <= int(value) <= high:
            raise Failed('%s phải là số từ %d đến %d.' % (label, low, high))
        values.append(int(value))
    return values


def listen_port(path):
    found = re.search(r'^ListenPort = (\d+)$', keep.read_tunnel(path), re.M)
    return int(found[1]) if found else 0


def port_changed(name, port):
    """The firewall rule of the earlier port is replaced, and Windows keeps the new port for WireGuard."""
    import win
    try:
        win.reserve_udp_port(port)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        win.open_port(name, port)
    except (OSError, subprocess.SubprocessError) as exc:
        print("LỖI: không mở được Windows Firewall: " + type(exc).__name__, flush=True)


def change_port(folder, name, port):
    """New listen port, without taking the interface down."""
    path = saved(folder).get(name)
    if path is None:
        raise Failed('Interface này không do chương trình tạo. Hãy đổi port ở nơi đã tạo ra nó.')
    before = listen_port(path)
    if port == before:
        return
    if not udp_free(port):
        raise Failed('Port UDP %d đang có chương trình khác dùng.' % port)
    running = name in interfaces()
    try:
        if running:
            run('wg', 'set', name, 'listen-port', str(port))
        keep.write_tunnel(path, re.sub(r'^ListenPort = .*$', 'ListenPort = %d' % port, keep.read_tunnel(path), flags=re.M))
    except (OSError, subprocess.SubprocessError):
        try:
            if running:
                run('wg', 'set', name, 'listen-port', str(before))
        except (OSError, subprocess.SubprocessError):
            pass
        raise Failed('Không đổi được port của %s. Đã giữ port cũ.' % name) from None
    port_changed(name, port)


def address(path):
    found = re.search(r'^Address = (\S+)$', keep.read_tunnel(path), re.M)
    return ipaddress.ip_interface(found[1]) if found else None


def set_address(folder, name, wanted):
    """Make this the only address of a running interface, without taking it down: devices stay connected."""
    def now():
        return {'%s/%s' % (item['local'], item.get('prefixlen', 32)) for link in json.loads(run('ip', '-j', '-4', 'address', 'show', 'dev', name) or '[]') if link.get('ifname') == name for item in link.get('addr_info', ())}
    if now() != {str(wanted)}:  # A tunnel of Windows gets its address when it starts. The agent puts the devices back.
        restart(folder, name)


def change_address(folder, name, ip):
    """Another address inside the same network. Also completes a change that was cut off."""
    path = saved(folder).get(name)
    before = path and address(path)
    if not before:
        raise Failed('Interface này không do chương trình tạo. Hãy đổi IP ở nơi đã tạo ra nó.')
    wanted = ipaddress.ip_interface('%s/%d' % (ip, before.network.prefixlen))
    if wanted.network != before.network:
        raise Failed('IP %s không nằm trong dải %s của %s.' % (ip, before.network, name))
    if any(net.prefixlen == 32 and wanted.ip in net for other, net in networks_in_use() if other != name):
        raise Failed('IP %s đang có interface khác trên máy này dùng.' % ip)

    def use(value):
        if value != address(path):
            keep.write_tunnel(path, re.sub(r'^Address = .*$', 'Address = %s' % value, keep.read_tunnel(path), flags=re.M))
        if name in interfaces():
            set_address(folder, name, value)
    try:
        use(wanted)
    except (OSError, ValueError, subprocess.SubprocessError):
        try:
            use(before)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        raise Failed('Không đổi được IP của %s. Đã giữ IP cũ.' % name) from None


def stop_all(folder):
    """Turn off everything made here, for example before the machine changes its role. The files stay."""
    present = set(interfaces())
    for name, path in saved(folder).items():
        private = re.search(r'^PrivateKey = (\S+)$', keep.read_tunnel(path), re.M)
        if name in present and private and run('wg', 'show', name, 'public-key').strip() == public_key(private[1]):
            quick('down', path)
        network = forwarded(path)
        if network:
            try:
                wg_forward.remove(name, network)
            except (OSError, subprocess.SubprocessError):
                pass  # Without the interface these rules match nothing.


def restart(folder, name):
    """Take the interface down and up again. Peers that are not in its file have to be put back by the caller."""
    path = saved(folder).get(name)
    if path is None:
        raise Failed('Interface này không do chương trình tạo. Hãy khởi động lại ở nơi đã tạo ra nó.')
    if name in interfaces():
        quick('down', path)
    restore(folder)


def endpoint(path):
    """Where the VPS is reached: the only peer in a file made by nas_join."""
    found = re.findall(r'^Endpoint = (\S+)$', keep.read_tunnel(path), re.M)
    return found[0] if len(found) == 1 else ''


def change_endpoint(folder, name, value):
    """The VPS moved to another address. Its key is the same."""
    path = saved(folder).get(name)
    if path is None or not endpoint(path):
        raise Failed('Địa chỉ VPS của interface này không đổi ở đây được.')
    host, _, port = str(value).strip().rpartition(':')
    if not re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', host) or not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise Failed('Địa chỉ VPS phải có dạng IP:port hoặc tên-miền:port.')
    value, content = '%s:%d' % (host, int(port)), keep.read_tunnel(path)
    if value == endpoint(path):
        return
    key = re.search(r'\[Peer\]\s+PublicKey = (\S+)', content)[1]
    if name in interfaces():
        try:
            run('wg', 'set', name, 'peer', key, 'endpoint', value)
        except (OSError, subprocess.SubprocessError):
            raise Failed('Không dùng được địa chỉ %s. Kiểm tra lại IP hoặc tên miền.' % value) from None
    keep.write_tunnel(path, re.sub(r'^Endpoint = .*$', 'Endpoint = ' + value, content, flags=re.M))


def delete(folder, name):
    path = saved(folder).get(name)
    if path is None:
        raise Failed('Interface này không do chương trình tạo nên không xóa ở đây.')
    if name in interfaces():
        private = re.search(r'^PrivateKey = (\S+)$', keep.read_tunnel(path), re.M)
        if not private or run('wg', 'show', name, 'public-key').strip() != public_key(private[1]):
            raise Failed('Interface %s đang dùng key khác với bản đã lưu nên không xóa.' % name)
        quick('down', path)
    network = forwarded(path)
    if network:
        try:
            wg_forward.remove(name, network)
        except (OSError, subprocess.SubprocessError):
            pass  # Without the interface these rules match nothing.
    keep.remove_tunnel(path)
