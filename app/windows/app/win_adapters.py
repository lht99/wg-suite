"""IPv4 addresses of this computer, read from Windows directly: starting PowerShell takes seconds."""
import ctypes
from ctypes import wintypes
import socket

BUFFER_OVERFLOW = 111
SKIP = 0x2 | 0x4 | 0x8  # No anycast, multicast or DNS server addresses.


class SocketAddress(ctypes.Structure):
    _fields_ = [('address', ctypes.c_void_p), ('length', ctypes.c_int)]


class Unicast(ctypes.Structure):
    pass


Unicast._fields_ = [('length', wintypes.ULONG), ('flags', wintypes.DWORD), ('next', ctypes.POINTER(Unicast)), ('address', SocketAddress),
                    ('prefix_origin', ctypes.c_int), ('suffix_origin', ctypes.c_int), ('dad_state', ctypes.c_int),
                    ('valid', wintypes.ULONG), ('preferred', wintypes.ULONG), ('lease', wintypes.ULONG), ('prefix', ctypes.c_uint8)]


class Adapter(ctypes.Structure):
    pass


Adapter._fields_ = [('length', wintypes.ULONG), ('index', wintypes.DWORD), ('next', ctypes.POINTER(Adapter)), ('name', ctypes.c_char_p),
                    ('unicast', ctypes.POINTER(Unicast)), ('anycast', ctypes.c_void_p), ('multicast', ctypes.c_void_p), ('dns', ctypes.c_void_p),
                    ('suffix', ctypes.c_wchar_p), ('description', ctypes.c_wchar_p), ('friendly', ctypes.c_wchar_p)]


def addresses():
    """{name shown in Windows: [(address, prefix length)]}"""
    return {name: items for name, (_, items) in adapters().items()}


def indexes():
    return {name: index for name, (index, _) in adapters().items()}


def adapters():
    size, call = wintypes.ULONG(32768), ctypes.WinDLL('iphlpapi').GetAdaptersAddresses
    for _ in range(4):
        buffer = ctypes.create_string_buffer(size.value)
        code = call(socket.AF_INET, SKIP, None, buffer, ctypes.byref(size))
        if code != BUFFER_OVERFLOW:
            break
    if code:
        raise OSError(code, 'GetAdaptersAddresses')
    result, adapter = {}, ctypes.cast(buffer, ctypes.POINTER(Adapter))
    while adapter:
        found, item = [], adapter.contents.unicast
        while item:
            raw = ctypes.string_at(item.contents.address.address, 8)
            found.append((socket.inet_ntoa(raw[4:8]), item.contents.prefix))
            item = item.contents.next
        result[adapter.contents.friendly] = (adapter.contents.index, found)
        adapter = adapter.contents.next
    return result


def outgoing():
    """(adapter, address) that packets to the Internet use."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(('1.1.1.1', 53))  # Chooses a route, sends nothing.
        address = probe.getsockname()[0]
    name = next((n for n, items in addresses().items() if any(a == address for a, _ in items)), '')
    return name, address
