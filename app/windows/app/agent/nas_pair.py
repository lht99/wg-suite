"""Ask a Controller for approval instead of typing its registration key."""
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time

from modules.controller import request_controller
from pairing_crypto import code, commitment, new_key, transcript, unseal

POLL_SECONDS = 3
WAIT_SECONDS = 3600


def address(form):
    host, port = str(form.get('controller', '')).strip(), str(form.get('port', '')).strip()
    if not re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', host):
        raise ValueError('Địa chỉ Controller phải là IP hoặc tên miền, không kèm http:// hay port.')
    if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError('Port Controller phải là số từ 1 đến 65535.')
    return host, int(port)


class Pairing:
    """One approval request. `done(key)` runs in the background after approval."""
    def __init__(self, host, port, identity, done, request=request_controller, want=False, client=False):
        self.host, self.port, self.identity, self.done, self.request = host, port, identity, done, request
        self.want = want  # Ask for a peer as well: this machine has no interface yet.
        self.client = client  # Only use the VPN, be no gateway.
        self.state, self.message, self.code, self.role = 'starting', '', '', ''
        self.cancelled = threading.Event()

    def view(self):
        return {'state': self.state, 'message': self.message, 'code': self.code,
                'controller': self.host, 'port': self.port, 'role': self.role}

    def send(self, command, **fields):
        answer = self.request(dict(fields, cmd=command), self.host, self.port)
        return answer if isinstance(answer, dict) else {'status': 'error', 'message': 'invalid response'}

    def start(self):
        """Exchange keys now, so the user sees the code or the error at once."""
        private, public = new_key()
        nonce = secrets.token_bytes(32)
        wg_ip, key = self.identity['wg_ip'], self.identity['public_key']
        answer = self.send('agent_enroll_start', wg_ip=wg_ip, public_key=key, commit=commitment(public, nonce),
                           **({'want_peer': True} if self.want else {}), **({'want_client': True} if self.client else {}))
        if answer.get('status') != 'ok':
            text = self.explain(answer.get('message'))
            if self.want and 'chưa hỗ trợ' in text:
                text = 'VPS này chưa hỗ trợ cấp peer cho máy Windows. Cần WG Suite bản 75 trở lên trên VPS.'
            raise ValueError(text)
        if self.client and answer.get('client') is not True:
            raise ValueError('VPS này chưa hỗ trợ chế độ client. Hãy nâng VPS lên bản 94 trở lên.')
        try:
            controller, controller_nonce = bytes.fromhex(answer['controller_key']), bytes.fromhex(answer['nonce'])
            identifier = answer['id']
            if len(controller) != 32 or len(controller_nonce) != 32:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise ValueError('Controller này chưa hỗ trợ phê duyệt. Hãy nhập khóa đăng ký.')
        answer = self.send('agent_enroll_reveal', id=identifier, agent_key=public.hex(), nonce=nonce.hex())
        if answer.get('status') != 'ok':
            raise ValueError(self.explain(answer.get('message')))
        digest = transcript(wg_ip, key, public, nonce, controller, controller_nonce)
        self.code, self.state = code(digest), 'pending'
        threading.Thread(target=self.wait, args=(identifier, private, controller, digest), daemon=True).start()

    @staticmethod
    def explain(message):
        text = str(message or '')
        if 'too many' in text:
            return 'Controller đang có quá nhiều yêu cầu chờ. Hãy xử lý bớt trên web VPS.'
        if 'outside managed' in text:
            return 'Controller mới không quản lý dải IP của interface này.'
        if any(part in text for part in ('refused', 'timed out', 'unreachable', 'resolve', 'getaddrinfo', 'Errno', 'WinError')):
            return 'Không tới được Controller mới. Kiểm tra IP, port và tường lửa.'
        return 'Controller này chưa hỗ trợ phê duyệt. Hãy nhập khóa đăng ký.'

    def wait(self, identifier, private, controller, digest):
        end = time.monotonic() + WAIT_SECONDS
        while time.monotonic() < end and not self.cancelled.wait(POLL_SECONDS):
            answer = self.send('agent_enroll_status', id=identifier)
            if answer.get('status') != 'ok':
                if 'expired' in str(answer.get('message')):
                    break
                continue  # The network may come back.
            if answer.get('state') == 'rejected':
                self.state, self.message = 'failed', 'Controller đã từ chối yêu cầu.'
                return
            if answer.get('state') == 'approved':
                try:
                    key = unseal(private, controller, digest, answer['sealed']).decode('ascii')
                    if len(key) < 32:
                        raise ValueError
                except (KeyError, ValueError, AttributeError):
                    self.state, self.message = 'failed', 'Phản hồi phê duyệt không hợp lệ. Hãy gửi lại yêu cầu.'
                    return
                if self.cancelled.is_set():
                    return
                # The role the Controller already has; registering with another one would change it.
                self.role = answer['role'] if answer.get('role') in ('gateway', 'dual') else ''
                self.state = 'approved'
                try:
                    self.done(key)
                except Exception as exc:
                    self.state, self.message = 'failed', 'Không hoàn tất được: ' + (str(exc) or type(exc).__name__)[:200]
                return
        if not self.cancelled.is_set():
            self.state, self.message = 'failed', 'Yêu cầu đã hết hạn. Hãy gửi lại.'


def check_config(config):
    """Test settings in another process, so the running agent is not disturbed."""
    output = subprocess.run([sys.executable, '-B', os.path.abspath(__file__), 'check'], input=json.dumps(config),
                            capture_output=True, text=True, encoding='utf-8', timeout=60, env=dict(os.environ, PYTHONIOENCODING='utf-8'))
    try:
        return json.loads(output.stdout.splitlines()[-1])
    except (ValueError, IndexError):
        raise ValueError('Không chạy được bước kiểm tra')


if __name__ == '__main__' and sys.argv[1:] == ['check']:
    import win
    win.install()
    import nas_setup
    tested = json.load(sys.stdin)
    nas_setup.store.CANDIDATE = tested
    nas_setup.watch_controller()
    steps, result = nas_setup.check(tested)
    print(json.dumps({'steps': steps, 'desired': result and result['desired']}))
