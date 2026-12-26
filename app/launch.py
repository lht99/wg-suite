"""One image for both sides. Decides the mode, remembers the stack's settings, starts it.

The mode comes from WG_MODE, the saved record, or the data already in /state. Values given
by the stack are saved in /state/suite.json, so a later stack may leave them out.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'common'))
import suite
import version

CONFIG = HERE / 'config.json'  # Mounted by the oldest NAS stacks.
RUNNING = Path(tempfile.gettempdir()) / 'wg-suite-environment.json'  # Read by healthcheck.py.
MODES = ('controller', 'agent')
# Setting -> (new name, name used by the code of that mode). The old names keep working.
NAMES = {'controller': {'port': ('WEB_PORT', 'VPS_WEB_PORT'), 'bind': ('WEB_BIND', 'VPS_WEB_BIND'),
                        'hosts': ('WEB_HOSTS', 'VPS_WEB_HOSTS'), 'host_only': ('HOST_ONLY_GATEWAYS', 'ADMIN_HOST_ONLY_GATEWAYS')},
         'agent': {'port': ('WEB_PORT', 'NAS_WEB_PORT'), 'bind': ('WEB_BIND', 'NAS_WEB_BIND'),
                   'mode': ('AGENT_MODE', 'NAS_AGENT_MODE'), 'firewall': ('GATEWAY_MANAGEMENT', 'NAS_GATEWAY_MANAGEMENT')}}


def evidence():
    """Modes whose data is already in the state folder."""
    found = set()
    if any((suite.ROOT / n).exists() for n in ('settings.json', 'web.json', 'data/gateway.db')):
        found.add('controller')
    if CONFIG.is_file() or any((suite.ROOT / n).exists() for n in ('manager.json', 'agent.db', 'install-complete.json',
                                                              'managed_peers.json', 'managed-scope.json')):
        found.add('agent')
    return found


def read_record():
    try:
        return suite.read()
    except ValueError:
        raise SystemExit('Tệp suite.json trong thư mục dữ liệu bị hỏng. Khôi phục tệp này hoặc xóa nó rồi khai báo lại stack.')


def choose_edition(record, old_data):
    """Which program runs, and in which folder. Copies the data when the user has just switched."""
    if not suite.hybrid():
        if record.get('edition') != 'next':  # An earlier package: use its data where it is.
            record.update(edition='next', folder='')
        record.pop('trial', None)
    elif 'edition' not in record:
        record.update(edition='current' if old_data else 'next', folder='')
    if record['edition'] == 'next' and record.pop('copy_again', False):
        try:
            record['copied'] = suite.make_copy()
            record['copied_at'] = int(time.time())
        except (OSError, ValueError, sqlite3.Error) as exc:
            print('Không sao chép được dữ liệu, giữ bản cũ: ' + type(exc).__name__, flush=True)
            suite.to_current(record)
            record['failed'] = 'Chưa chuyển được vì sao chép dữ liệu bị lỗi (%s). Bản cũ đang chạy.' % type(exc).__name__
    if record['edition'] == 'next' and 'trial' in record:
        if record['trial'] <= 0:
            suite.to_current(record)
            record['failed'] = 'Bản 74 không chạy ổn định nên bản cũ đã tự chạy lại. Xem log container.'
            print(record['failed'], flush=True)
        else:
            record['trial'] -= 1
    return record


def choose_mode(record, environ):
    wanted = environ.get('WG_MODE', '').strip().lower()
    if wanted and wanted not in MODES:
        raise SystemExit('WG_MODE phải là controller (VPS) hoặc agent (NAS).')
    known = {record['mode']} if record else evidence()
    if record and wanted and wanted != record['mode'] and wanted == record.get('stack_mode'):
        print('Chế độ %s được chọn trên web, thay cho WG_MODE=%s trong stack.' % (record['mode'], wanted), flush=True)
        return record['mode']
    if wanted and known and wanted not in known:
        raise SystemExit('Thư mục dữ liệu này thuộc chế độ %s nhưng stack yêu cầu %s. Kiểm tra lại volume.' % (', '.join(known), wanted))
    if wanted:
        record.pop('stack_mode', None)  # The stack and the web page agree again.
        return wanted
    if not known:  # Nothing saved yet: a stack of an earlier package names its variables after the mode.
        known = {mode for mode, prefix in (('controller', 'VPS_'), ('agent', 'NAS_')) if any(k.startswith(prefix) for k in environ)}
    if len(known) != 1:
        raise SystemExit('Hãy đặt WG_MODE trong stack: controller cho VPS, agent cho NAS.')
    return known.pop()


def output(*command):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=8, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def usable(address):
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((address, 0))
        return True
    except OSError:
        return False
    finally:
        probe.close()


def lan_address():
    """The address of the default network card. WireGuard and container networks are not used."""
    tunnels = set(output('wg', 'show', 'interfaces').split())
    skip = lambda name: name in tunnels or re.match(r'lo$|docker|br-|veth|wg|tun|tap|virbr', name)
    try:
        route = json.loads(output('ip', '-j', 'route', 'get', '1.1.1.1') or '[]')
        if route and not skip(route[0].get('dev', 'lo')):
            return route[0]['prefsrc']
        for link in json.loads(output('ip', '-j', '-4', 'address', 'show') or '[]'):
            if not skip(link.get('ifname', 'lo')):
                for item in link.get('addr_info', ()):
                    if not ipaddress.ip_address(item['local']).is_link_local:
                        return item['local']
    except (ValueError, KeyError):
        pass
    return ''


def free_port(address, first):
    for port in range(first, first + 100):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind((address, port))
            return port
        except OSError:
            continue
        finally:
            probe.close()
    raise SystemExit('Không tìm được port trống cho web. Hãy đặt WEB_PORT trong stack.')


def plan(environ):
    """(mode, environment of the program, record to save)."""
    record = read_record()
    mode = choose_mode(record, environ)
    old_data = bool(evidence())
    given = {}
    for name, names in NAMES[mode].items():
        value = next((environ[n].strip() for n in names if environ.get(n, '').strip()), '')
        if value:
            given[name] = value
    values = {**record.get('settings', {}), **given}
    if mode == 'agent':
        bind = values.get('bind')
        if bind and 'bind' not in given and not usable(bind):
            print('Địa chỉ %s không còn trên máy, tìm địa chỉ LAN khác.' % bind, flush=True)
            bind = ''
        elif bind and not usable(bind):
            raise SystemExit('Địa chỉ %s trong stack không có trên máy này. Sửa hoặc bỏ dòng khai báo địa chỉ web.' % bind)
        if not bind:
            bind = lan_address()
            if not bind:
                raise SystemExit('Không tìm được IP LAN. Hãy đặt WEB_BIND trong stack.')
        if not values.get('port'):
            values['port'] = str(free_port(bind, 44350))
        running = dict(values, bind=bind)
    else:
        running = values
    result = {k: v for k, v in environ.items() if k not in {n for names in NAMES[mode].values() for n in names}}
    result['PYTHONPATH'] = os.pathsep.join(filter(None, (str(HERE / 'common'), environ.get('PYTHONPATH'))))
    result['WG_SUITE_ORIGINAL'] = json.dumps({n: environ.get(n) for names in NAMES[mode].values() for n in names})
    result.update({NAMES[mode][name][1]: str(value) for name, value in running.items() if name in NAMES[mode]})
    record = choose_edition(dict(record, version=1, mode=mode, settings=values), old_data)
    home = str(suite.ROOT / record['folder'])
    if mode == 'controller':
        result['WG_STATE_DIR'] = home
        result.setdefault('WG_RUNTIME_DIR', '/run/wg-controller' if os.access('/run', os.W_OK) else str(RUNNING.parent / 'wg-controller'))
    else:
        result['NAS_STATE_DIR'] = home
    return mode, result, record


def stop_other_mode(folder):
    """Interfaces of the mode that was just left would otherwise stay with nobody in charge."""
    import wg_tunnel
    try:
        wg_tunnel.stop_all(folder)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print('Không tắt được hết interface của chế độ cũ: ' + type(exc).__name__, flush=True)


def drop_fetched(folders):
    """Versions 87 to 103 could fetch a newer program. Those copies are not used any more; they hold no settings."""
    for folder in folders:
        shutil.rmtree(folder / 'program', ignore_errors=True)
        for path in (folder / 'source').glob('wg-suite-v*.tgz'):
            path.unlink(missing_ok=True)
        try:
            (folder / 'source').rmdir()  # Only when nothing else is in it.
        except OSError:
            pass


def main():
    try:
        mode, environment, record = plan(dict(os.environ))
        (suite.ROOT / record['folder']).mkdir(mode=0o700, exist_ok=True)
        if 'stop' in record:
            stop_other_mode(suite.ROOT / record.pop('stop'))
        before, record['program'] = record.get('program'), version.VERSION  # 'version' is the form of this record.
        if record != read_record():
            suite.write(record)
        drop_fetched({suite.ROOT, suite.ROOT / record['folder']})
        added = {k: v for k, v in environment.items() if os.environ.get(k) != v}
        program = HERE / record['edition'] / mode
        RUNNING.write_text(json.dumps({'program': str(program), 'environment': added}))
    except OSError as exc:
        raise SystemExit('Không ghi được thư mục dữ liệu /state: ' + type(exc).__name__)
    print('WG Suite bản %s · chế độ %s%s' % (version.VERSION, mode, ' · kế thừa' if record['edition'] != 'next' else ''), flush=True)
    if before and before != version.VERSION:
        print('Đã cập nhật từ bản %s lên bản %s' % (before, version.VERSION) if version.newer(version.VERSION, before) else 'Đã đổi từ bản %s về bản %s' % (before, version.VERSION), flush=True)
    sys.stdout.flush()
    os.execve(sys.executable, [sys.executable, '-B', '-u', str(program / 'main.py')], environment)


if __name__ == '__main__':
    main()
