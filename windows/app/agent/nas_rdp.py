"""Remote Desktop to this computer: only where the program of Windows has the part for it."""
import re

import keep
import nas_client
import store
import wg_tunnel

try:
    import win_rdp
except ImportError:
    win_rdp = None  # A máy Windows.

FILE = 'rdp.json'


def networks():
    """The networks of the VPNs that were made here."""
    clients = nas_client.names()
    found = {str(wg_tunnel.network(path)) for name, path in wg_tunnel.saved(store.ROOT).items() if name not in clients}
    return sorted((found | {nas_client.load(name)['config']['network'] for name in clients}) - {'None'})


def addresses():
    """Where a device of the VPN finds this computer."""
    clients, found = nas_client.names(), []
    for name, path in wg_tunnel.saved(store.ROOT).items():
        if name not in clients:
            found += re.findall(r'^Address = ([0-9.]+)', keep.read_tunnel(path), re.M)
    return sorted({*found, *(nas_client.load(name)['config']['address'] for name in clients)})


def view():
    return win_rdp and dict(win_rdp.view(store.ROOT / FILE), at=addresses())


def report():
    """The port, or 0 while it is off. A máy Windows says nothing."""
    return {'rdp': win_rdp.active(store.ROOT / FILE)} if win_rdp else {}


def switch(on):
    if win_rdp is None:
        raise ValueError('Remote Desktop chỉ có trên Windows.')
    win_rdp.switch_on(store.ROOT / FILE, networks()) if on else win_rdp.switch_off(store.ROOT / FILE)


def keep_up(again=False):
    if win_rdp:
        win_rdp.keep_up(store.ROOT / FILE, networks(), again)

