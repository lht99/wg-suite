"""Windows in place of the few Linux commands that the shared agent code runs.

install() replaces subprocess.run for 'wg', 'wg-quick' and 'ip' only; every other command runs as
usual. Interfaces are tunnel services of the official WireGuard program, so they come back by
themselves after a reboot.
"""
import ctypes
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import keep
import win_adapters

WIREGUARD = Path(os.environ.get('ProgramFiles', r'C:\Program Files')) / 'WireGuard'
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
_run = subprocess.run


def native(command, **options):
    options.setdefault('creationflags', NO_WINDOW)
    return _run([str(c) for c in command], **options)


def text_of(command, timeout=30):
    return native(command, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)


def finished(command, stdout='', code=0, stderr='', check=False):
    if code and check:
        raise subprocess.CalledProcessError(code, command, stdout, stderr)
    return subprocess.CompletedProcess(command, code, stdout, stderr)


def running():
    return text_of([WIREGUARD / 'wg.exe', 'show', 'interfaces']).stdout.split()


def service(name):
    return 'WireGuardTunnel$' + name


def service_exists(name):
    return text_of(['sc.exe', 'query', service(name)]).returncode == 0


def stopped(name):
    """Not merely slow to start."""
    shown = text_of(['sc.exe', 'query', service(name)])
    return shown.returncode != 0 or bool(re.search(r':\s+1\s', shown.stdout))


def clear(name):
    """Remove a WireGuard leftover that is not a live tunnel: a stopped tunnel service and its adapter, so its VPN
    range is freed without a reboot. Never touches a running tunnel. Returns True when the name no longer holds an
    address afterwards; a pure ghost adapter with no service needs a reboot, and then this returns False."""
    if name in running():
        return False  # A live tunnel: never touch it.
    if service_exists(name):
        text_of([WIREGUARD / 'wireguard.exe', '/uninstalltunnelservice', name])
        wait_for(lambda: not service_exists(name))
    return not win_adapters.addresses().get(name)


def repoint(name, old, new):
    """Give the service of a tunnel another file. It is read at its next start; the running tunnel is not touched."""
    import winreg
    where = 'SYSTEM\\CurrentControlSet\\Services\\' + service(name)

    def program():
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, where) as key:
            return winreg.QueryValueEx(key, 'ImagePath')[0]
    try:
        before = program()
    except OSError:
        return not service_exists(name)  # No service yet: it will be made with the new file.
    if str(old) not in before:
        return False
    wanted = before.replace(str(old), str(new))
    text_of(['sc.exe', 'config', service(name), 'binPath=', wanted])
    return program() == wanted


def wait_for(test, seconds=25):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if test():
            return True
        time.sleep(0.5)
    return False


def _excluded_ranges():
    """[(start, end, administered)] that Windows keeps out of its dynamic UDP range; '*' marks administered ones."""
    found = []
    for line in text_of(['netsh', 'int', 'ipv4', 'show', 'excludedportrange', 'udp']).stdout.splitlines():
        match = re.match(r'\s*(\d+)\s+(\d+)\s*(\*?)\s*$', line)
        if match:
            found.append((int(match[1]), int(match[2]), bool(match[3])))
    return found


def udp_excluded(port):
    """True when Windows has reserved this UDP port out of its dynamic range (the NAT service or Hyper-V after a
    reboot), so a bind is refused. An administered exclusion (marked * in the listing) is ours and does not count:
    it only keeps the port free for WireGuard to bind."""
    port = int(port)
    return any(start <= port <= end and not administered for start, end, administered in _excluded_ranges())


def udp_administered(port):
    """True when this UDP port has an administered exclusion (a '*' line): reserved for an app to bind, e.g. by us."""
    port = int(port)
    return any(start <= port <= end and administered for start, end, administered in _excluded_ranges())


def reserve_udp_port(port):
    """Keep Windows' dynamic allocator (NAT / Hyper-V) from taking this UDP port. Returns True only once verified
    that the port really has an administered exclusion afterwards (added now, or already there); False if the add
    failed and there is still no administered exclusion."""
    text_of(['netsh', 'int', 'ipv4', 'add', 'excludedportrange', 'protocol=udp', 'startport=%d' % int(port), 'numberofports=1', 'store=persistent'])
    return udp_administered(port)


def claim(port):
    """Make a UDP port ready for WireGuard to bind and keep: free it from a dynamic reservation if Windows grabbed
    it, then reserve it (administered). Returns True when it is reserved."""
    reclaim_port(port)
    return reserve_udp_port(port)


def port_holder(port):
    """Best-effort 'name (PID n)' of a process bound to this UDP port, or '' — for telling the user who holds it."""
    port = int(port)
    try:
        for line in text_of(['netstat', '-a', '-n', '-o', '-p', 'UDP']).stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0].upper() == 'UDP' and parts[1].rsplit(':', 1)[-1] == str(port):
                pid = parts[-1]
                shown = text_of(['tasklist', '/fi', 'PID eq %s' % pid, '/nh', '/fo', 'csv']).stdout
                found = re.search(r'"([^"]+)"', shown)
                return '%s (PID %s)' % (found[1] if found else '?', pid)
    except (OSError, ValueError, subprocess.SubprocessError):
        return ''
    return ''


def reclaim_port(port):
    """The NAT service (winnat) can reserve a block of UDP ports after a reboot, WireGuard's among them, so the
    bind is refused. Only then is it worth stopping winnat (which blinks shared Internet): a port held by a real
    program is not helped that way. Stop winnat to release the block, mark this port as administered so the
    allocator leaves it for WireGuard now and after a reboot, then start winnat again.

    /y answers the "stop dependent services" prompt so it cannot hang; a timeout guards each step.
    Returns True when the port is bindable afterwards (no longer in a dynamic reservation)."""
    if not udp_excluded(port):
        return True  # Held by a real program, not a Windows reservation: nothing winnat can do.
    try:
        native(['net', 'stop', 'winnat', '/y'], timeout=60)
        try:
            reserve_udp_port(port)
        finally:
            native(['net', 'start', 'winnat'], timeout=60)
    except subprocess.SubprocessError:
        pass
    return not udp_excluded(port)


def claim_ports(folder):
    """At startup (install runs this): make sure Windows leaves each tunnel's UDP port for WireGuard. Reclaim any
    port the NAT service grabbed after a reboot, and reserve the rest so it will not grab them next time. Done once
    per port — an administered reservation then lasts — with a line for the log so the installer can show it."""
    for path in keep.tunnels(Path(folder) / 'wireguard'):
        try:  # One unreadable tunnel file must not stop the others being secured.
            found = re.search(r'^ListenPort = (\d+)$', keep.read_tunnel(path), re.M)
            if not found:
                continue
            port = found[1]
            if udp_excluded(port):
                if reclaim_port(port):
                    print('Cổng UDP %s của %s bị Windows giữ sau khi khởi động; đã đòi lại và đặt trước cho WireGuard.' % (port, path.stem), flush=True)
                else:
                    print('LỖI: cổng UDP %s của %s bị Windows giữ mà chưa giải phóng được; sẽ thử cổng khác khi dựng tunnel.' % (port, path.stem), flush=True)
            elif not reserve_udp_port(port):
                print('CẢNH BÁO: chưa đặt trước được cổng UDP %s của %s.' % (port, path.stem), flush=True)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print('Không xử lý được cổng cho %s: %s' % (path.stem, type(exc).__name__), flush=True)


def quick(action, path):
    """'' or the reason why the tunnel service did not start or stop."""
    path = Path(path)
    name, program = path.stem, WIREGUARD / 'wireguard.exe'
    if action == 'down':
        text_of([program, '/uninstalltunnelservice', name])
        return '' if wait_for(lambda: name not in running() and not service_exists(name)) else 'Dịch vụ tunnel không dừng'
    existed = service_exists(name)
    if existed:  # Stopped by hand, or still starting after a reboot.
        text_of(['sc.exe', 'start', service(name)])
    else:
        result = text_of([program, '/installtunnelservice', keep.on_disk(path)])
        if result.returncode:
            return (result.stderr or result.stdout).strip() or 'WireGuard từ chối cấu hình'
    if wait_for(lambda: name in running() and win_adapters.addresses().get(name)):
        port = re.search(r'^ListenPort = (\d+)$', keep.read_tunnel(path), re.M)
        if port:
            open_port(name, port[1])
        return ''
    if keep.on_disk(path) != path and stopped(name):  # A tunnel that runs matters more than an encrypted file.
        keep.to_plain(path)
        text_of([program, '/uninstalltunnelservice', name])
        wait_for(lambda: not service_exists(name))
        print('WireGuard không chạy được với cấu hình đã mã hóa của %s, dùng file thường.' % name, flush=True)
        return quick(action, path)
    if not existed:
        text_of([program, '/uninstalltunnelservice', name])
    return 'Dịch vụ tunnel không khởi động. Mở WireGuard để xem log'


def switch_off(name):
    """Stop somebody else's tunnel and keep it from starting with Windows. Its configuration stays."""
    text_of(['sc.exe', 'config', service(name), 'start=', 'disabled'])
    text_of(['sc.exe', 'stop', service(name)])
    return wait_for(lambda: name not in running())


def switch_on(name):
    text_of(['sc.exe', 'config', service(name), 'start=', 'auto'])
    text_of(['sc.exe', 'start', service(name)])
    return wait_for(lambda: name in running())


def rules(name, port=0, network=''):
    """Rules of Windows Firewall for one tunnel: {name of the rule: its conditions}.

    The port lets devices start a handshake from outside. The network lets them reach this computer inside the tunnel."""
    found = {}
    if port:
        found['WG Agent ' + name] = ['protocol=UDP', 'localport=%d' % int(port)]
    if network:
        found['WG Agent %s VPN' % name] = ['protocol=any', 'remoteip=%s' % network]
    return found


def rule_command(rule, conditions):
    return ['netsh', 'advfirewall', 'firewall', 'add', 'rule', 'name=' + rule, 'dir=in', 'action=allow', 'profile=any'] + conditions


def allow(name, port=0, network=''):
    """Put these rules in place, each one instead of its earlier version. Says what happened."""
    done = True
    for rule, conditions in rules(name, port, network).items():
        what = 'port UDP %s' % port if 'protocol=UDP' in conditions else 'dải IP VPN %s' % network
        text_of(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=' + rule])
        result = text_of(rule_command(rule, conditions))
        if result.returncode:
            done = False
            print('LỖI: không mở được %s trong Windows Firewall cho %s: %s' % (what, name, ' '.join((result.stdout + result.stderr).split())[:200]), flush=True)
        else:
            print('THÀNH CÔNG: đã mở %s trong Windows Firewall cho %s' % (what, name), flush=True)
    return done


def open_port(name, port):
    """Windows Firewall: WireGuard packets from outside to this port. Its own rule is replaced."""
    return allow(name, port)


def listening(name):
    """The UDP port of a running tunnel, also of one that was made with the WireGuard application."""
    shown = text_of([WIREGUARD / 'wg.exe', 'show', name, 'listen-port']).stdout.strip()
    return int(shown) if shown.isdigit() else 0


def firewall_view(name, network):
    """For the page: whether both rules exist, and the commands to add them by hand."""
    wanted = rules(name, listening(name), network)
    return {'open': bool(wanted) and all(text_of(['netsh', 'advfirewall', 'firewall', 'show', 'rule', 'name=' + rule]).returncode == 0 for rule in wanted),
            'commands': [' '.join('"%s"' % part if ' ' in part else part for part in rule_command(rule, conditions)) for rule, conditions in wanted.items()]}


def open_ports(folder):
    """At every start: somebody may have removed the rule while the tunnel stayed up."""
    for path in keep.tunnels(Path(folder) / 'wireguard'):
        port = re.search(r'^ListenPort = (\d+)$', keep.read_tunnel(path), re.M)
        if port:
            open_port(path.stem, port[1])


def let_in(name, network, on):
    """Other devices of the VPN may connect to this computer, or no longer."""
    if on:
        return allow(name, network=network)
    rule = next(iter(rules(name, network=network)))
    text_of(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=' + rule])
    print('Đã bỏ rule cho dải VPN vào máy này qua ' + name, flush=True)
    return True


def close_port(name):
    for rule in rules(name, 1, 'x'):
        text_of(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=' + rule])


def ip(arguments):
    """The parts of `ip -j` that the agent reads."""
    words = [a for a in arguments if not a.startswith('-')]
    if words[:2] == ['address', 'show']:
        wanted = words[3] if words[2:3] == ['dev'] else None
        return json.dumps([{'ifname': name, 'addr_info': [{'family': 'inet', 'local': a, 'prefixlen': p} for a, p in items]}
                           for name, items in win_adapters.addresses().items() if wanted in (None, name)])
    if words[:2] == ['route', 'get']:
        name, address = win_adapters.outgoing()
        return json.dumps([{'dev': name, 'prefsrc': address}])
    if words[:3] == ['route', 'show', 'dev']:
        import ipaddress
        return json.dumps([{'dst': str(ipaddress.ip_interface('%s/%d' % item).network)} for item in win_adapters.addresses().get(words[3], ())])
    if words[:1] == ['rule']:
        return '[]'
    if words[:1] == ['link']:  # Only asks whether an interface can be made.
        if not (WIREGUARD / 'wireguard.exe').is_file():
            raise FileNotFoundError('wireguard.exe')
        return ''
    raise FileNotFoundError('ip ' + ' '.join(words))


def run(command, *positional, **options):
    words = [str(c) for c in command] if isinstance(command, (list, tuple)) else []
    if not words or words[0] not in ('wg', 'wg-quick', 'ip', 'nft', 'iptables', 'iptables-nft', 'iptables-legacy'):
        if words:
            options.setdefault('creationflags', NO_WINDOW)
        return _run(command, *positional, **options)
    check = options.get('check', False)
    if words[0] == 'wg':
        result = native([WIREGUARD / 'wg.exe'] + words[1:], **options)
        if words[1:2] == ['set'] and words[3:4] == ['listen-port'] and result.returncode == 0:
            open_port(words[2], words[4])
        return result
    if words[0] == 'wg-quick':
        reason = quick(words[1], words[2])
        return finished(words, code=1 if reason else 0, stderr=reason, check=check)
    if words[0] == 'ip':
        return finished(words, ip(words[1:]))
    raise FileNotFoundError(words[0])  # There is no iptables; wg_forward uses Windows itself.


def install():
    subprocess.run = run


def one_per_name(name):
    """A handle while no other program on this computer has the name, else None."""
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel.CreateMutexW(None, True, 'Global\\' + name)
    if handle and ctypes.get_last_error() != 183:  # ERROR_ALREADY_EXISTS
        return handle
    if handle:
        kernel.CloseHandle(ctypes.c_void_p(handle))
    return None


def end_children_with_me():
    """Every process started from here ends when this one does, also when it is killed."""
    class Limits(ctypes.Structure):
        _fields_ = [('process_time', ctypes.c_int64), ('job_time', ctypes.c_int64), ('flags', ctypes.c_uint32), ('minimum', ctypes.c_size_t),
                    ('maximum', ctypes.c_size_t), ('active', ctypes.c_uint32), ('affinity', ctypes.c_size_t), ('priority', ctypes.c_uint32), ('scheduling', ctypes.c_uint32),
                    ('io', ctypes.c_uint64 * 6), ('process_memory', ctypes.c_size_t), ('job_memory', ctypes.c_size_t), ('peak_process', ctypes.c_size_t), ('peak_job', ctypes.c_size_t)]
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateJobObjectW.restype = kernel.GetCurrentProcess.restype = ctypes.c_void_p
    job, limits = kernel.CreateJobObjectW(None, None), Limits(flags=0x2000)  # KILL_ON_JOB_CLOSE
    done = job and kernel.SetInformationJobObject(ctypes.c_void_p(job), 9, ctypes.byref(limits), ctypes.sizeof(limits)) \
        and kernel.AssignProcessToJobObject(ctypes.c_void_p(job), ctypes.c_void_p(kernel.GetCurrentProcess()))
    if not done:
        print('Không gắn được tiến trình con vào chương trình chính.', file=sys.stderr, flush=True)
    return job
