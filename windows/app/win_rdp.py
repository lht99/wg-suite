"""Remote Desktop of this computer, for the devices of the VPN only. Off until the person who uses it switches it on.

The rules of the firewall name the network of the VPN. The ones that Windows has for Remote Desktop, which let every
network in, are left alone. What was set before is kept in a file and put back when it is switched off.
"""
import json
import os
from pathlib import Path
import socket
import time
import winreg

import suite
import win

TERMINAL = r'SYSTEM\CurrentControlSet\Control\Terminal Server'
LISTENER = TERMINAL + r'\WinStations\RDP-Tcp'
POLICY = r'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
WINDOWS = r'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
DENY, SIGN_IN_FIRST = 'fDenyTSConnections', 'UserAuthentication'
RULES = {'WG Agent RDP TCP': 'TCP', 'WG Agent RDP UDP': 'UDP'}


class Refused(ValueError):
    pass


def value(path, name):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def put(path, name, number):
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, number)


def answers(port):
    for _ in range(20):
        try:
            socket.create_connection(('127.0.0.1', port), 0.5).close()
            return True
        except OSError:
            time.sleep(0.25)
    return False


def port():
    found = value(LISTENER, 'PortNumber')
    return found if type(found) is int and 0 < found < 65536 else 3389


def refusal():
    """Why this Windows cannot be reached with Remote Desktop, or ''."""
    if str(value(WINDOWS, 'EditionID') or '').startswith('Core'):
        return 'Windows bản Home không cho máy khác điều khiển bằng Remote Desktop. Cần Windows Pro, Enterprise hoặc Education.'
    if value(POLICY, DENY) == 1:
        return 'Chính sách của tổ chức (Group Policy) đang cấm Remote Desktop trên máy này.'
    return ''


def saved(file):
    try:
        data = json.loads(suite.read_text(file))
        return data if isinstance(data, dict) and isinstance(data.get('networks'), list) else None
    except (OSError, ValueError):
        return None


def write(file, data):
    temporary = Path(str(file) + '.new')
    temporary.write_text(json.dumps(data), encoding='utf-8')
    suite.put_in_place(temporary, file)


def active(file):
    """The port while this program lets devices in and Windows really does, else 0."""
    return port() if saved(file) and value(TERMINAL, DENY) == 0 and value(POLICY, DENY) != 1 else 0


def view(file):
    return {'on': bool(active(file)), 'port': port(), 'refusal': refusal(), 'before': value(TERMINAL, DENY) == 0 and not saved(file)}


def shut():
    for rule in RULES:
        win.text_of(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=' + rule])


def let_in(networks):
    shut()
    for rule, protocol in RULES.items():
        result = win.text_of(win.rule_command(rule, ['protocol=' + protocol, 'localport=%d' % port(), 'remoteip=' + ','.join(networks)]))
        if result.returncode:
            raise Refused('Không thêm được rule vào Windows Firewall: ' + ' '.join((result.stdout + result.stderr).split())[:200])


def switch_on(file, networks):
    reason = refusal()
    if reason:
        raise Refused(reason)
    if not networks:
        raise Refused('Máy này chưa vào VPN nào do agent tạo. Kết nối với VPS trước rồi bật lại.')
    known = saved(file)
    write(file, {'before': known['before'] if known else {DENY: value(TERMINAL, DENY), SIGN_IN_FIRST: value(LISTENER, SIGN_IN_FIRST)}, 'networks': networks, 'port': port()})
    try:
        let_in(networks)
        put(LISTENER, SIGN_IN_FIRST, 1)  # The password is asked for before the screen of Windows is shown.
        put(TERMINAL, DENY, 0)
        code = win.text_of(['sc.exe', 'start', 'TermService']).returncode
        if code not in (0, 1056):  # 1056: it runs already.
            raise Refused('Dịch vụ Remote Desktop Services không chạy được (mã %d). Mở services.msc xem nó có bị tắt không.' % code)
        if not answers(port()):
            raise Refused('Đã bật nhưng Windows chưa mở port %d. Khởi động lại máy rồi bật lại.' % port())
    except (Refused, OSError) as exc:
        switch_off(file)
        raise exc if isinstance(exc, Refused) else Refused('Windows không cho đổi cài đặt Remote Desktop (%s). Agent phải chạy bằng quyền Administrator.' % type(exc).__name__) from None
    print('THÀNH CÔNG: đã cho phép Remote Desktop từ dải VPN %s, port %d' % (', '.join(networks), port()), flush=True)


def switch_off(file):
    """The rules go first, so that nobody gets in even when the rest fails."""
    known = saved(file)
    shut()
    if known:
        before = known['before']
        put(TERMINAL, DENY, 0 if before.get(DENY) == 0 else 1)
        if type(before.get(SIGN_IN_FIRST)) is int:
            put(LISTENER, SIGN_IN_FIRST, before[SIGN_IN_FIRST])
        Path(file).unlink(missing_ok=True)
        print('Đã tắt Remote Desktop qua VPN' + ('. Remote Desktop của Windows vẫn bật như trước khi dùng nút này.' if before.get(DENY) == 0 else ''), flush=True)


def keep_up(file, networks, again=False):
    """After a start, and when the network of the VPN or the port of Remote Desktop has changed."""
    known = saved(file)
    if not known:
        return
    if not networks:
        switch_off(file)  # The VPN was removed. Its range may be the home network of somebody else tomorrow.
    elif again or known['networks'] != networks or known.get('port') != port():
        let_in(networks)
        write(file, dict(known, networks=networks, port=port()))


if __name__ == '__main__':  # From Uninstall.ps1.
    win.install()
    switch_off(Path(os.environ['ProgramData']) / 'WG-Agent' / 'rdp.json')
