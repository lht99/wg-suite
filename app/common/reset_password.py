"""A new password for the web page of this machine, for somebody who forgot it. Whoever can run this has the machine anyway.

VPS and NAS: sudo docker exec NAME python /app/common/reset_password.py
Windows, as administrator: see the guide.
"""
import json
import os
from pathlib import Path
import secrets
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import suite

LETTERS = 'abcdefghjkmnpqrstuvwxyz23456789'  # Nothing that looks like something else.


def place():
    """(file with the account, page it belongs to)"""
    if os.name == 'nt':
        root = Path(os.environ.get('WG_AGENT_STATE') or Path(os.environ['ProgramData']) / 'WG-Agent')
        return root / 'manager.json', 'WG Agent'
    record = suite.read()
    home = suite.ROOT / str(record.get('folder') or '')
    if record.get('mode') == 'controller':
        return home / 'settings.json', 'Controller'
    return home / 'manager.json', 'agent'


def derive(password, salt):
    import hashlib
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()


def replace(path, data):
    """At once or not at all, with the rights of the earlier file."""
    temporary = path.with_name('.%s.reset' % path.name)
    temporary.unlink(missing_ok=True)
    with os.fdopen(os.open(temporary, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), 'w', encoding='utf-8') as file:
        json.dump(data, file, ensure_ascii=False, indent=1)
        file.flush()
        os.fsync(file.fileno())
    for attempt in range(100):
        try:
            return os.replace(temporary, path)
        except PermissionError:  # Windows, while the agent reads it.
            if attempt == 99:
                raise
            time.sleep(0.02)


def main():
    path, page = place()
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        name = data['auth']['username']
    except FileNotFoundError:
        raise SystemExit('Trang này chưa có tài khoản nào. Mở trang web và tạo tài khoản bằng mã cài đặt trong log.')
    except PermissionError:
        raise SystemExit('Không đủ quyền đọc dữ liệu. Trên Windows hãy mở PowerShell bằng Run as administrator.')
    except (ValueError, KeyError, TypeError):
        raise SystemExit('Tệp %s bị hỏng nên không đổi gì.' % path.name)
    password = '-'.join(''.join(secrets.choice(LETTERS) for _ in range(5)) for _ in range(3))
    salt = secrets.token_hex(16)
    replace(path, dict(data, auth={'username': name, 'salt': salt, 'hash': derive(password, salt)}))
    print('Đã đặt mật khẩu mới cho trang %s.' % page)
    print('  Tên đăng nhập: %s' % name)
    print('  Mật khẩu:      %s' % password)
    if data['auth'].get('totp'):
        print('Đăng nhập hai lớp đã được tắt. Bật lại trong trang nếu cần.')
    print('Đăng nhập rồi đổi mật khẩu trong trang. Các trình duyệt đang mở phải đăng nhập lại.')


if __name__ == '__main__':
    main()
