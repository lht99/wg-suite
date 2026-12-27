"""First join of a máy Windows that has no WireGuard interface: ask the VPS for a peer, then make the interface.

The WireGuard private key is made here, unless the administrator lets this machine take the place of an earlier one.
Then the key of that one, like address, VPS key and registration key, arrives encrypted after the code was compared.
"""
import ipaddress
import json
import re
import time

import keep
import nas_backup
import nas_install
import nas_pair
from nas_interfaces import READER
import store
import wg_tunnel

DRAFT = 'draft.json'  # Read once by the installer of the new interface.


def checked(answer):
    """The approved settings, or ValueError. They end up in commands, so every field is verified."""
    tunnel = answer['tunnel']
    address, vps = ipaddress.IPv4Interface(tunnel['address']), ipaddress.IPv4Address(tunnel['vps_ip'])
    if not 16 <= address.network.prefixlen <= 30 or vps not in address.network or vps == address.ip:
        raise ValueError('address')
    if not wg_tunnel.valid_key(tunnel['public_key']) or type(tunnel['port']) is not int or not 1 <= tunnel['port'] <= 65535:
        raise ValueError('key or port')
    if not re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?:[0-9]{1,5}', tunnel['endpoint']):
        raise ValueError('endpoint')
    if not isinstance(answer['key'], str) or len(answer['key']) < 32:
        raise ValueError('registration key')
    return {'address': str(address), 'vps': str(vps), 'port': tunnel['port'], 'key': answer['key'],
            'peer': {'public_key': tunnel['public_key'], 'endpoint': tunnel['endpoint'], 'allowed_ips': '%s/32' % vps},
            'restore': nas_backup.whole(answer['restore']) if 'restore' in answer else None}


class Join:
    """One request. `manage(name)` starts the installer page of the new interface and returns its port."""
    def __init__(self, host, port, manage, forward=True, listen_port=0, keepalive=2, request=nas_pair.request_controller, free=lambda: (lambda: None)):
        self.free = free  # Takes away the tunnel that this one replaces, and returns a function that brings it back.
        self.manage, self.forward, self.private = manage, forward, wg_tunnel.new_key()
        self.listen_port, self.keepalive = listen_port, keepalive
        self.result = {}
        identity = {'wg_ip': '', 'public_key': wg_tunnel.public_key(self.private)}
        self.pairing = nas_pair.Pairing(host, port, identity, self.approved, request, want=True)
        self.start, self.cancelled = self.pairing.start, self.pairing.cancelled

    def view(self):
        return dict(self.pairing.view(), **self.result)

    def approved(self, text):
        try:
            got = checked(json.loads(text))
        except (KeyError, TypeError, ValueError):
            raise ValueError('VPS trả về cấu hình không hợp lệ.') from None
        undo, copy = self.free(), got['restore']
        try:
            if copy:
                port = copy['listen_port'] if wg_tunnel.udp_free(copy['listen_port']) else self.listen_port
                name = wg_tunnel.create(store.ROOT, got['address'], copy['private'], port, peers=[got['peer']], forward=copy['forward'])
                self.keepalive = copy['keepalive']
            else:
                name = wg_tunnel.create(store.ROOT, got['address'], self.private, self.listen_port, peers=[got['peer']],
                                        forward=self.forward)
        except BaseException:
            undo()
            raise
        READER.discovered_at = None  # Look again now instead of in five seconds.
        folder = store.ROOT / name
        if folder.exists():  # Data of an earlier interface with this name, with another address and key.
            folder.rename(store.ROOT / ('%s.old-%d' % (name, time.time())))
        folder.mkdir(mode=0o700, exist_ok=True)
        address = str(ipaddress.ip_interface(got['address']).ip)
        nas_install.write_record(folder / DRAFT, keep.pack({'controller': got['vps'], 'port': got['port'], 'interface': name, 'wg_ip': address, 'persistent_keepalive': self.keepalive,
                                                  'registration': {'key': got['key'], 'role': 'gateway'}}))
        if copy:
            nas_install.write_record(folder / nas_backup.KEPT, {'version': 1, 'settings': copy['settings']})
            if copy['relay']:
                try:
                    wg_tunnel.set_relay(store.ROOT, name, True)
                except wg_tunnel.Failed as exc:
                    print('LỖI: chưa bật lại được việc nối các máy qua máy này: %s' % exc, flush=True)
        print('Đã tạo interface %s · %s%s' % (name, got['address'], ' từ bản sao lưu' if copy else ''), flush=True)
        self.result = {'interface': name, 'wg_ip': address}
        self.result = dict(self.result, page=self.manage(name))
