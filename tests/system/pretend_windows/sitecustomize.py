"""Loaded by every Python process of a pretended Windows computer: its WireGuard, services, firewall and routes."""
import json
import os
import subprocess
import sys
import types
import zlib
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(1, os.path.dirname(HERE))
import pretend
import process

pretend.probe_tools()

process.sign(os.environ['PIDS'])
pretend.busy_files(('read_text', 'read_bytes'), ('.json', '.conf', '.dpapi'))


def tunnel(action, path):
    if action == '/uninstalltunnelservice':
        return pretend.quick('down', path + '.conf')
    if path.endswith('.dpapi'):
        import keep
        plain = Path(pretend.FILE + '.d') / Path(path).name[:-6]
        plain.parent.mkdir(exist_ok=True)
        plain.write_text(keep.decrypt(pretend.REAL_BYTES(Path(path))).decode(), encoding='utf-8')
        path = str(plain)
    return pretend.quick('up', path)


def service(words):
    name, off, data = words[2].split('$')[1], pretend.read(pretend.FILE + '.off', {}), pretend.read()
    if words[1] == 'stop' and name in data:
        off[name] = data.pop(name)
    elif words[1] == 'start' and name in off:
        data[name] = off.pop(name)
    elif words[1] not in ('config', 'stop', 'start'):
        return pretend.answer(code=0 if name in data else 1)
    pretend.write(off, pretend.FILE + '.off')
    pretend.write(data)
    return pretend.answer()


def run(command, **options):
    words = [str(w) for w in command]
    name = os.path.basename(words[0]).lower()
    if name in ('ping', 'tracert', 'traceroute', 'tracepath'):
        return pretend.run([name, *words[1:]], **options)
    if name == 'wg.exe':
        options.pop('creationflags', None)
        result = pretend.run(['wg'] + words[1:], **options)
        if options.get('check') is False and isinstance(result.stdout, str):
            result.stdout = result.stdout.encode()
        return result
    if name == 'wireguard.exe':
        return tunnel(words[1], words[2])
    if name == 'sc.exe' and words[-1] == 'TermService':
        return pretend.answer(code=1056)
    if name == 'sc.exe':
        return service(words)
    if name == 'netsh':
        if 'route' in words:
            routes, network = set(pretend.read(pretend.FILE + '.routes', [])), next(w for w in words if w.startswith('prefix='))[7:]
            pretend.write(sorted(routes | {network} if 'add' in words else routes - {network}), pretend.FILE + '.routes')
        if 'rule' in words:
            rules, rule = pretend.read(pretend.FILE + '.rules', {}), next(w for w in words if w.startswith('name='))[5:]
            rules.pop(rule, None)
            pretend.write({**rules, **({rule: words} if 'add' in words else {})} if 'show' not in words else pretend.read(pretend.FILE + '.rules', {}), pretend.FILE + '.rules')
        return pretend.answer()
    if name == 'powershell.exe':
        if 'Find-NetRoute' in words[-1]:
            return subprocess.CompletedProcess(command, 0, b'Ethernet', b'')
        nat = pretend.FILE + '.nat'
        if 'Schedule.Service' in words[-1]:  # No agent of an earlier time.
            return pretend.answer('[]\n')
        if 'New-NetNat' in words[-1]:
            pretend.write(1, nat)
        elif 'Remove-NetNat -Confirm' in words[-1] and os.path.exists(nat):
            os.unlink(nat)
        return pretend.answer(json.dumps({'complete': os.path.exists(nat), 'reason': ''}) + '\n')
    return pretend.REAL(command, **options)


def addresses():
    return {**({} if pretend.lan()['links'] else {'Ethernet': [('10.0.0.24', 24)]}), **{n: [(a.split('/')[0], int(a.split('/')[1]))] for n, a in pretend.lan()['links'].items()}, **pretend.networks()}


subprocess.run = run
import socket
socket.socket = pretend.on_lan(socket.socket)
sys.modules['win_adapters'] = types.SimpleNamespace(addresses=addresses, indexes=lambda: {name: 7 for name in addresses()}, outgoing=lambda: next(((n, a.split('/')[0]) for n, a in pretend.lan()['links'].items()), ('Ethernet', '10.0.0.24')))


class Popen(subprocess.Popen):
    """Children must never see the real WireGuard of this computer."""
    def __init__(self, arguments, *more, **options):
        environment = dict(options.get('env') or os.environ)
        if HERE not in environment.get('PYTHONPATH', ''):
            environment['PYTHONPATH'] = HERE + os.pathsep + environment.get('PYTHONPATH', '')
        super().__init__(arguments, *more, **dict(options, env=environment))


subprocess.Popen = Popen
try:
    import win
    import win_routes
    win.WIREGUARD = Path(pretend.FILE + '.tools')  # Also where WireGuard is not installed, like on the computers of GitHub.
    win.WIREGUARD.mkdir(exist_ok=True)
    for tool in ('wireguard.exe', 'wg.exe'):
        (win.WIREGUARD / tool).touch()
    import win_rdp  # The registry of this computer stays as it is.
    settings = pretend.FILE + '.registry'
    win_rdp.value = lambda path, name: pretend.read(settings, {'EditionID': 'Professional', 'fDenyTSConnections': 1, 'UserAuthentication': 0} ).get(name) if path != win_rdp.POLICY else None
    win_rdp.put = lambda path, name, number: pretend.write(dict(pretend.read(settings, {'EditionID': 'Professional', 'fDenyTSConnections': 1, 'UserAuthentication': 0}), **{name: number}), settings)
    win_rdp.answers = lambda port: True
    alone = win.one_per_name  # Several pretended computers run at the same time.
    win.one_per_name = lambda name: alone('%s-%08x' % (name, zlib.crc32(pretend.FILE.encode())))
    win_routes.table = lambda index: set(pretend.read(pretend.FILE + ".routes", []))
    win_routes.beside = lambda name: {}  # There is only one way out.
    win_routes.hosts = lambda index: {n[:-3] for n in win_routes.table(index) if n.endswith('/32')}
except ImportError:
    pass
