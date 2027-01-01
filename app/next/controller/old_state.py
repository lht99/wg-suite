"""Back up a Controller, and take one over from a backup or from the archive (.tgz, .tar) of its state folder.

A backup is the same kind of archive with only what is needed, encrypted with the user's password.

Only three things are read: settings, the database and the file of its WireGuard interface. Nothing
is unpacked by name, so an archive cannot place files elsewhere, and an interface file with commands
in it (PostUp and the like, which wg-quick would run as root) is refused.
"""
from contextlib import closing
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tarfile
import tempfile
import time

from modules import gateway_db
import peer_issue
from settings import Invalid
import version
import keep
import wg_tunnel

LIMIT = 64 * 1024 * 1024  # Of the upload, and of each file inside.
MARK = 'from-archive.json'  # Says that the import folder was filled here and may be emptied here.
MAGIC = b'WG-CONTROLLER-BACKUP-1\n'
# The one description of what a Controller consists of, used by backup() and by take().
FORMAT, ABOUT = 1, 'backup.json'  # Only in backups made here; a state folder has no such file.
SETTINGS, DATABASE, CLI_KEYS, INTERFACE_FILE = 'settings.json', 'data/gateway.db', 'data/gateway_cli_keys.json', 'wireguard/%s.conf'
PRIVATE = re.compile(r'(?im)^\s*PrivateKey\s*=\s*(\S+)')
KEPT = {'peer_dns': str, 'default_gateway': str, 'gateway_dns': dict, 'daily_backup': dict, 'log_days': int, 'own_keys': str}  # Settings that go over without being asked for in the form.
INTERFACE = {'privatekey', 'address', 'listenport', 'mtu'}
PEER = {'publickey', 'presharedkey', 'allowedips', 'endpoint', 'persistentkeepalive'}


def cipher(password, salt):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # Only needed here and for HTTPS.
    return AESGCM(hashlib.scrypt(password.encode('utf-8'), salt=salt, n=2 ** 15, r=8, p=1, maxmem=2 ** 26, dklen=32))


def seal(archive, password):
    if not 10 <= len(password) <= 200:
        raise Invalid('Mật khẩu của file sao lưu phải có ít nhất 10 ký tự.')
    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + cipher(password, salt).encrypt(nonce, archive, MAGIC)


def unseal(content, password):
    if not content.startswith(MAGIC):
        return content
    if not password:
        raise Invalid('File này có mật khẩu. Hãy nhập mật khẩu bạn đã đặt lúc sao lưu.')
    from cryptography.exceptions import InvalidTag
    body = content[len(MAGIC):]
    try:
        return cipher(password[:200], body[:16]).decrypt(body[16:28], body[28:], MAGIC)
    except (InvalidTag, ValueError):
        raise Invalid('Mật khẩu của file không đúng, hoặc file bị hỏng.') from None


def backup(state, data, password, about=None, interface='', adopt=()):
    """(archive, whether the interface and its key are in it). The Controller goes on running. Without a password
    (None) it is not encrypted.

    A move adds what a backup leaves out: `about` for the other VPS, the text of an `interface` that was made
    elsewhere, and in `adopt` its peers, so that the new VPS gives them out again."""
    files = {ABOUT: json.dumps({'format': FORMAT, 'version': version.VERSION, **(about or {})}).encode(), SETTINGS: json.dumps({k: v for k, v in data.items() if k not in ('auth', 'trusted')}, ensure_ascii=False).encode()}
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / 'gateway.db'
        with closing(sqlite3.connect((state / DATABASE).resolve().as_uri() + '?mode=ro', uri=True, timeout=10)) as old, closing(sqlite3.connect(copy)) as new:
            old.backup(new)
            if adopt:
                with new:
                    new.execute(peer_issue.TABLE)
                    new.executemany('INSERT OR IGNORE INTO issued_peers VALUES(?,?,?,?)', adopt)
        files[DATABASE] = copy.read_bytes()
    keys, conf = state / CLI_KEYS, wg_tunnel.saved(state).get(data['interface'])
    if keys.is_file():
        files[CLI_KEYS] = keys.read_bytes()
    if conf or interface:
        files[INTERFACE_FILE % data['interface']] = conf.read_bytes() if conf else interface.encode()
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w:gz') as tar:
        for name, content in files.items():
            item = tarfile.TarInfo('state/' + name)
            item.size, item.mode = len(content), 0o600
            tar.addfile(item, io.BytesIO(content))
    return seal(out.getvalue(), password) if password is not None else out.getvalue(), bool(conf or interface)


def members(archive):
    """{path without a leading ./: content} of the few files that matter."""
    found, total = {}, 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode='r:*') as tar:
            for number, item in enumerate(tar):
                name = re.sub(r'^(\./)+', '', item.name)
                if number > 20000:
                    break
                if not item.isfile() or not re.search(r'(^|/)(suite\.json|%s|%s|%s(-wal|-journal)?|%s|%s)$' % (*map(re.escape, (ABOUT, SETTINGS, DATABASE, CLI_KEYS)), re.escape(INTERFACE_FILE).replace('%s', '[^/]+')), name):
                    continue
                total += item.size
                if item.size > LIMIT or total > 2 * LIMIT:
                    raise Invalid('Tệp trong bản sao lưu quá lớn.')
                found[name] = tar.extractfile(item).read()
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        if isinstance(exc, Invalid):
            raise
        raise Invalid('Không đọc được file. Cần file tải từ nút Sao lưu, hoặc file .tgz của thư mục state trên VPS cũ.') from None
    return found


def load(files, name):
    try:
        data = json.loads(files[name].decode('utf-8'))
    except (KeyError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def home(files):
    """The folder of the Controller that was in use: package 73 and mode changes keep several."""
    for name in sorted((n for n in files if n.rpartition('/')[2] == 'suite.json'), key=len):
        root, suite = name[:-len('suite.json')], load(files, name) or {}
        folder = suite.get('folder', '') if suite.get('mode') == 'controller' else ((suite.get('homes') or {}).get('controller') or {}).get('folder')
        if isinstance(folder, str) and (load(files, root + (folder + '/' if folder else '') + SETTINGS) or {}).get('interface'):
            return root + (folder + '/' if folder else '')
    for name in sorted((n for n in files if n.rpartition('/')[2] == SETTINGS), key=len):
        if (load(files, name) or {}).get('interface'):
            return name[:-len(SETTINGS)]
    raise Invalid('Trong file này không có Controller đã cài. Hãy nén cả thư mục state của VPS cũ, không phải của NAS.')


def clean_conf(raw):
    """The same interface file, or Invalid when it holds anything but keys and addresses."""
    section, seen = '', {}
    lines = raw.decode('utf-8', 'replace').splitlines()
    for line in lines:
        text = line.strip()
        if not text or text.startswith('#'):
            continue
        if text.lower() in ('[interface]', '[peer]'):
            section = text.lower()
            continue
        key, equals, value = (part.strip() for part in text.partition('='))
        if not equals or key.lower() not in (INTERFACE if section == '[interface]' else PEER if section == '[peer]' else ()):
            raise Invalid('File interface trong bản sao lưu có dòng lạ (%s) nên không dùng.' % key[:30])
        if section == '[interface]':
            seen[key.lower()] = value
    try:
        address = ipaddress.ip_interface(seen['address'])
        port = int(seen['listenport'])
    except (KeyError, ValueError):
        raise Invalid('File interface trong bản sao lưu bị thiếu địa chỉ hoặc port.') from None
    if not wg_tunnel.valid_key(seen.get('privatekey')) or not 1 <= port <= 65535 or address.version != 4:
        raise Invalid('File interface trong bản sao lưu không hợp lệ.')
    return '\n'.join(lines) + '\n', address, port


def database(files, base, target):
    """A checked copy, also when the archive was made while the Controller was running."""
    if base + DATABASE not in files:
        raise Invalid('Trong bản sao lưu không có data/gateway.db.')
    folder = tempfile.mkdtemp()
    try:
        for part in ('', '-wal', '-journal'):
            if base + DATABASE + part in files:
                (Path(folder) / ('gateway.db' + part)).write_bytes(files[base + DATABASE + part])
        try:
            with closing(sqlite3.connect(Path(folder) / 'gateway.db')) as old, closing(sqlite3.connect(target)) as new:
                if old.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                    raise Invalid('Database trong bản sao lưu bị hỏng. Hãy dừng container trên VPS cũ rồi nén lại.')
                old.backup(new)
                known = {r[0] for r in new.execute('SELECT wg_ip FROM gateways')}
                if new.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='issued_peers'").fetchone():
                    known |= {r[0] for r in new.execute('SELECT wg_ip FROM issued_peers')}  # Given out a moment ago.
                count = len(known)
        except sqlite3.Error:
            raise Invalid('Database trong bản sao lưu không đọc được. Hãy dừng container trên VPS cũ rồi nén lại.') from None
    finally:
        for _ in range(100 if os.name == 'nt' else 1):  # Windows can hold the just-closed sqlite file a moment.
            try:
                shutil.rmtree(folder)
                break
            except OSError:
                time.sleep(0.01)
    reason = gateway_db.problem(target)
    if reason:
        raise Invalid('Database trong bản sao lưu không dùng được: ' + reason)
    os.chmod(target, 0o600)
    return count


def look(archive, password=''):
    """(about, settings) of a backup without using it."""
    files = members(unseal(archive, password))
    base = home(files)
    return load(files, base + ABOUT) or {}, load(files, base + SETTINGS)


def obstacles(name, network):
    """What on this machine stops an interface with this name and network."""
    if name in wg_tunnel.interfaces():
        return ['VPS này đang có interface tên %s. Hãy tắt nó rồi thử lại.' % name]  # Its network is the same one.
    return ['Dải %s đang được %s dùng trên VPS này.' % (network, other) for other, net in wg_tunnel.networks_in_use() if net.overlaps(network)]


def take(archive, state, password='', udp_port=0):
    """Fill the import folder and start the old interface. The user then goes on with the normal installation."""
    files = members(unseal(archive, password))
    base = home(files)
    about = load(files, base + ABOUT) or {}
    if about.get('format', FORMAT) != FORMAT:
        raise Invalid('File này được tạo bởi WG Suite bản %s mới hơn. Hãy dùng bản đó trở lên để nhập.' % str(about.get('version', ''))[:16])
    old = load(files, base + SETTINGS)
    name, folder = str(old['interface']), state / 'import'
    if folder.exists() and any(folder.iterdir()) and not (folder / MARK).is_file():
        raise Invalid('Thư mục state/import đang có tệp khác. Hãy dời các tệp đó đi rồi thử lại.')
    conf = files.get(base + INTERFACE_FILE % name) if wg_tunnel.valid_name(name) else None
    text = clean_conf(conf)[0] if conf else ''
    port = clean_conf(conf)[2] if conf else 0
    if text and udp_port:
        text, port = re.sub(r'(?im)^\s*ListenPort\s*=.*$', 'ListenPort = %d' % udp_port, text), udp_port
    present = name in wg_tunnel.interfaces()
    if text and present and about.get('elsewhere') and not udp_port and wg_tunnel.run('wg', 'show', name, 'public-key').strip() == wg_tunnel.public_key(PRIVATE.search(text)[1]):
        text = ''  # Restored where WGDashboard still runs the same interface: use that one.
    if text:
        for reason in obstacles(name, clean_conf(conf)[1].network):
            raise Invalid(reason)
        if not wg_tunnel.udp_free(port):
            raise Invalid('Port UDP %d của interface cũ đang có chương trình khác dùng.' % port)
    folder.mkdir(mode=0o700, exist_ok=True)
    for item in folder.iterdir():
        if item.is_file():
            remove_file(item)
    (folder / MARK).write_text('{}', encoding='utf-8')  # First: whatever follows was written here.
    count = database(files, base, folder / 'gateway.db')
    private(folder / 'registration.key', str(old.get('key', '')) + '\n')
    if base + CLI_KEYS in files:
        private(folder / 'gateway_cli_keys.json', files[base + CLI_KEYS].decode('utf-8', 'replace'))
    kept = {k: old[k] for k in KEPT if isinstance(old.get(k), KEPT[k])}
    private(folder / MARK, json.dumps(kept))
    if text:
        path = state / wg_tunnel.FOLDER / (name + '.conf')
        keep.write_tunnel(path, text)
        try:
            wg_tunnel.restore(state)
        except (OSError, ValueError) as exc:
            keep.remove_tunnel(path)
            raise Invalid('Không bật được interface cũ: %s' % exc) from None
    return {'interface': name, 'made': bool(text), 'present': present or bool(text), 'network': old.get('network', ''), 'port': old.get('port', 0), 'udp_port': port,
            'web_hosts': (old.get('web') or {}).get('hosts', []), 'public_host': old.get('public_host', ''), 'machines': count, 'host_only': ', '.join(old.get('host_only', ()))}


def private(path, text):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as file:
        file.write(text)


def remove_file(path):
    """Windows can release an archive file a moment after its reader closed it."""
    for _ in range(100 if os.name == 'nt' else 1):
        try:
            path.unlink(missing_ok=True)
            return
        except PermissionError:
            time.sleep(0.01)
    path.unlink(missing_ok=True)


def finish(state):
    """After the installation: settings that the form does not show, then remove the copies of the keys."""
    folder = state / 'import'
    if not (folder / MARK).is_file():
        return {}
    try:
        kept = json.loads((folder / MARK).read_text(encoding='utf-8'))
    except ValueError:
        kept = {}
    for name in ('gateway.db', 'registration.key', 'gateway_cli_keys.json', MARK):
        remove_file(folder / name)
    try:
        folder.rmdir()
    except OSError:
        pass  # Something else is in it.
    return kept
