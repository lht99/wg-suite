"""What people do with the suite, one function for each part. All run on a NAS and on Windows, and need nothing of each other."""
from pathlib import Path
import re
import time

from harness import NETWORK, PASSWORD, Gateway, Phone, Refused, free_port, ready, wait

ONE, RANGE = '11.11.11.11/32', '12.12.12.0/24'


def fast(look, limit=10):
    start = time.time()
    wait(look, limit)
    return round(time.time() - start, 2)


def routes(folder, windows):
    """Networks set by hand on the agent, beside those of the Controller."""
    s, g, lan, store = ready(folder, windows)
    try:
        state = lambda peer: s.applied(g.ip, peer['wg_ip'])
        for body in ({'action': 'add', 'network': 'bad', 'key': lan['public_key']}, {'action': 'add', 'network': NETWORK + '.9', 'key': lan['public_key']}, {'action': 'add', 'network': ONE, 'key': 'x'}, {'action': 'x'}, {}):
            try:
                g.manual(body)
            except Refused as exc:
                assert exc.status == 400, exc
            else:
                raise AssertionError(body)
        g.web.refused('/settings/routes', {'action': 'add', 'network': ONE, 'key': lan['public_key']}, port=g.page)  # Without the token of the page.
        rows = g.manual({'action': 'add', 'network': '11.11.11.11', 'key': lan['public_key']})['routes']
        assert rows[0]['state'] == 'on' and ONE in g.networks(lan) and ONE in g.machine.routes(), rows
        seen = wait(lambda: state(lan) if state(lan)['manual'] else None)
        assert seen['state'] == 'match' and not s.vps('/admin/v1/health')['route_mismatches'], seen
        s.said('route thủ công: áp dụng ngay, Controller thấy')

        s.link(g.ip, lan['wg_ip'], '%s/32,%s' % (lan['wg_ip'], ONE))
        assert wait(lambda: state(lan) if state(lan)['manual'][0]['state'] == 'same' else None)['state'] == 'match'
        s.link(g.ip, lan['wg_ip'], lan['wg_ip'] + '/32')
        wait(lambda: state(lan)['manual'][0]['state'] == 'on')
        assert ONE in g.networks(lan)
        s.said('Controller giao cùng dải: đã có sẵn; lấy lại thì route thủ công còn')

        s.link(g.ip, store['wg_ip'], '%s/32,%s,192.168.88.0/24' % (store['wg_ip'], ONE))
        held = wait(lambda: state(store) if state(store)['state'] == 'manual' else None)
        assert held['manual'][0]['peer'] == lan['wg_ip'] and ONE in g.networks(lan) and g.networks(store) == {store['wg_ip'] + '/32', '192.168.88.0/24'}, held
        assert g.manual()['routes'][0]['state'] == 'other' and not s.vps('/admin/v1/health')['route_mismatches']
        wait(lambda: 'ĐÃ CÓ RULE THỦ CÔNG' in s.controller.log())
        s.said('Controller giao cho máy khác: giữ rule thủ công, báo về')

        g.restart()
        wait(lambda: g.manual()['routes'][0]['state'] == 'other')
        assert ONE in g.networks(lan) and ONE not in g.networks(store)
        s.controller.stop()
        rows = g.manual({'action': 'add', 'network': RANGE, 'key': lan['public_key']})['routes']
        assert rows[1]['state'] == 'on' and RANGE in g.networks(lan) and RANGE in g.machine.routes(), rows
        g.manual({'action': 'remove', 'network': RANGE})
        assert RANGE not in g.networks(lan) and RANGE not in g.machine.routes()
        s.restart_controller()
        g.wait_ok()
        s.said('khởi động lại agent và mất VPS: route thủ công vẫn chạy')

        g.manual({'action': 'remove', 'network': ONE})
        wait(lambda: state(store)['state'] == 'match')
        assert ONE in g.networks(store) and ONE not in g.networks(lan)
        s.link(g.ip, store['wg_ip'], store['wg_ip'] + '/32')
        wait(lambda: not g.machine.routes() & {ONE, '192.168.88.0/24'})
        times = []
        for n in range(4):
            network = '172.29.%d.0/24' % n
            s.link(g.ip, store['wg_ip'], '%s/32,%s' % (store['wg_ip'], network))
            times.append((fast(lambda: network in g.networks(store)), fast(lambda: state(store)['state'] == 'match')))
        s.said('xóa route: dải về đúng máy; giây từ Controller tới agent và báo lại:', times)
    finally:
        s.close()


def sign_in(folder, windows):
    """Codes of a phone, forgotten passwords, and what the Controller can do about them."""
    s, g, lan, store = ready(folder, windows)
    try:
        page, other = g.web, type(g.web)(g.machine.port)
        codes = lambda: s.extras('agent_otp', g.ip)['otp']
        login = lambda password=PASSWORD, **more: other.refused('/api/login', {'username': 'admin', 'password': password, **more})
        gateway = {'wg_ip': g.ip, 'public_key': g.key}
        assert page('/api/interfaces')['two_factor'] is False
        phone = Phone(page('/api/two-factor', {'action': 'start', 'password': PASSWORD})['secret'])
        assert not page('/api/interfaces')['two_factor']
        page('/api/two-factor', {'action': 'on', 'code': phone.code()})
        assert login()['need_code'] and 'need_code' not in login('wrong wrong')
        wait(codes)
        s.vps('/api/agent-otp', {'action': 'require'})
        wait(lambda: page('/api/interfaces')['otp_required'])
        assert 'yêu cầu' in page.refused('/api/two-factor', {'action': 'off', 'password': PASSWORD, 'code': '000000'})['error']
        other.login(code=phone.code())
        s.said('OTP agent: bật; khi bắt buộc thì giữ mã đang dùng và không tắt được')

        s.vps('/api/agent-otp', {'action': 'reset', **gateway})
        wait(lambda: codes() is False)
        shown = login()['set_up']
        assert shown['qr']['path'] and shown['secret'] != phone.secret and 'need_code' in login(code='000000')
        phone = Phone(shown['secret'])
        other.login(code=phone.code())
        wait(codes)
        s.vps('/api/agent-otp', {'action': 'off'})
        wait(lambda: codes() is False and not page('/api/interfaces')['otp_required'])
        other.login()
        s.said('đặt lại OTP: phải quét QR mới; tắt cho mọi agent: chỉ cần mật khẩu')

        asked = lambda: [h for h in s.vps('/api/requests')['help'] if h['wg_ip'] == g.ip]
        first = other('/api/help', {})
        assert wait(asked)[0]['code'] == first['code']
        s.vps('/api/agent-password', {'action': 'refuse', **gateway})
        wait(lambda: other('/api/help', {'id': first['id']})['state'] == 'refused' and not asked())
        second = other('/api/help', {})
        wait(asked)
        made = s.vps('/api/agent-password', {'action': 'reset', **gateway})
        wait(lambda: s.vps('/api/agent-password', {'action': 'state', 'public_key': g.key, 'order': made['id']})['state'] == 'done')
        assert other('/api/help', {'id': second['id']})['state'] == 'done' and 'error' in login()
        other.login(made['password'])
        assert page('/api/interfaces')['step'] == 'login' and wait(lambda: not asked())
        assert made['password'] not in s.controller.log() + g.machine.log()
        for body in ({'action': 'x'}, {'action': 'reset', **lan}, {'action': 'reset'}):
            s.vps.refused('/api/agent-password', body)
            s.vps.refused('/api/agent-otp', body)
        page.login(made['password'])
        g.wait_ok()
        s.said('xin hỗ trợ: từ chối, rồi duyệt; mật khẩu mới dùng được, trình duyệt cũ bị thoát')
    finally:
        s.close()


def copies(folder, windows):
    """The Controller keeps copies of an agent: put back on the same machine, and on a new one that takes its place."""
    s, g, lan, store = ready(folder, windows)
    try:
        mine = lambda: s.extras('agent_backups', g.ip)
        marks = lambda: [c['id'] for c in mine()['copies']]
        first = wait(marks, 80, 'bản sao lưu đầu tiên')
        g.manual({'action': 'add', 'network': RANGE, 'key': lan['public_key']})
        g.restart()  # Looks again at once, so that this does not take a minute.
        good = wait(lambda: marks()[0] if marks() != first else None, 70, 'bản sao lưu có route')
        private = next(l.split(' = ')[1].strip() for l in tunnel_text(g).splitlines() if l.startswith('PrivateKey'))
        assert private.encode() not in database(s).read_bytes() and private not in s.controller.log() + g.machine.log()
        g.manual({'action': 'remove', 'network': RANGE})
        s.vps('/api/agent-restore', {'id': good})
        wait(lambda: RANGE in g.networks(lan) and mine()['state'] == 'Đã khôi phục')
        for wrong in (9999, None, 'x'):
            s.vps.refused('/api/agent-restore', {'id': wrong})
        s.said('sao lưu đã mã hóa; khôi phục cài đặt cho agent đang chạy')

        before, new = g.machine.interfaces()[g.interface], Gateway(s, 'nas2')
        g.machine.stop()
        request = new.request()
        approve = lambda number: {'id': request['id'], 'approve': True, 'restore': str(number)}
        assert request['can_restore'] and 'vẫn đang kết nối' in s.vps.refused('/api/approve', approve(good))['error']
        s.absent(g.ip)
        for wrong in (9999, 'x', '-1'):
            s.vps.refused('/api/approve', approve(wrong))
        assert s.peer(g.ip)['public_key'] == g.key and s.vps('/api/requests')['requests'][0]['public_key'] == request['public_key']  # Nothing was lost by the mistakes.
        s.vps('/api/approve', approve(good))
        wait(lambda: new.join_state(), what='máy mới nhận bản sao lưu')
        s.absent(g.ip, False)
        new.finish()
        after = new.machine.interfaces()[new.interface]
        assert (new.ip, new.key, after['pub'], after['port']) == (g.ip, g.key, before['pub'], before['port'])
        wait(lambda: RANGE in new.networks(lan) and store['public_key'] in new.machine.interfaces()[new.interface]['peers'] and RANGE in new.machine.routes())
        assert new.manual()['routes'][0]['state'] == 'on'
        s.said('máy mới thay máy cũ: giữ IP, khóa, port và route thủ công')
    finally:
        s.close()


def database(s):
    return s.folder / 'vps/data/gateway.db'


def tunnel_text(g):
    plain = Path(str(g.machine.wireguard) + '.d') / (g.interface + '.conf')
    return (plain if plain.exists() else g.machine.state / 'wireguard' / (g.interface + '.conf')).read_text('utf-8')


def client(folder, windows):
    """A Windows computer that only uses the VPN. The gateway is a NAS or Windows."""
    s, g, lan, store = ready(folder, windows)
    try:
        laptop = s.agent('laptop', windows=True)
        web = laptop.web
        laptop.start().account()
        web.refused('/api/help', {})  # It has no Controller yet.
        web('/api/join', {'mode': 'client', 'controller': '127.0.0.1', 'port': s.sync})
        request = wait(lambda: s.vps('/api/requests')['requests'])[0]
        assert request['client'] and not request['can_restore']
        s.vps('/api/approve', {'id': request['id'], 'approve': True, 'label': 'Laptop', 'gateway': g.ip, 'gateway_allowed': ONE, 'dns': '1.1.1.1', 'wg_ip': '', 'relay': False})
        made = wait(lambda: (lambda state: state if state.get('client') else None)(web('/api/join')), what='client vào VPN')
        name, me = made['interface'], s.peer(made['wg_ip'])
        look = lambda: next(i for i in web('/api/interfaces')['interfaces'] if i['interface'] == name)['client']
        up = lambda: name in laptop.interfaces()
        fine = lambda: look()['state'] == 'ok' and up()
        nets = lambda: ','.join(laptop.interfaces()[name]['peers'].values())
        wait(fine)
        assert ONE in nets()
        wait(lambda: me['public_key'] in g.machine.interfaces()[g.interface]['peers'])
        s.vps('/api/change-peer', {**me, 'label': 'Laptop', 'gateway': g.ip, 'gateway_allowed': RANGE, 'dns': '1.1.1.1'})
        times = [fast(lambda: RANGE in nets() and fine())]
        s.vps('/api/pause-peer', {**me, 'pause': True})
        times.append(fast(lambda: look()['state'] == 'paused' and not up(), 40))
        s.vps('/api/pause-peer', {**me, 'pause': False})
        times.append(fast(fine, 40))
        s.said('client: vào VPN; giây để nhận dải mới, bị tạm khóa, được mở lại:', times)

        press = lambda action: web('/api/client', {'interface': name, 'action': action})
        press('off')
        wait(lambda: not up())
        press('on')
        wait(fine)
        press('open')
        assert look()['open']
        press('shut')
        s.vps('/api/agent-otp', {'action': 'require'})
        wait(lambda: web('/api/interfaces')['otp_required'])
        second = type(web)(laptop.port)
        phone = Phone(second.refused('/api/login', {'username': 'admin', 'password': PASSWORD})['set_up']['secret'])
        second.login(code=phone.code())
        wait(lambda: s.extras('agent_otp', me['wg_ip'])['otp'])
        s.vps('/api/agent-otp', {'action': 'off'})
        wait(lambda: s.extras('agent_otp', me['wg_ip'])['otp'] is False)
        asked = second('/api/help', {})
        wait(lambda: any(h['code'] == asked['code'] for h in s.vps('/api/requests')['help']))
        word = s.vps('/api/agent-password', {'action': 'reset', **me})
        wait(lambda: s.vps('/api/agent-password', {'action': 'state', 'public_key': me['public_key'], 'order': word['id']})['state'] == 'done')
        web.login(word['password'])
        s.said('client: tắt, bật, mở tường lửa; OTP; xin hỗ trợ và đặt lại mật khẩu')

        s.controller.stop()
        wait(lambda: look()['state'] == 'lost', 70)
        assert up()  # The tunnel stays.
        s.restart_controller()
        wait(fine, 60)
        laptop.stop()
        laptop.start()
        wait(lambda: web.login(word['password']))
        wait(fine, 60)
        s.vps('/api/change-address', {**me, 'new_ip': NETWORK + '.55'})
        wait(lambda: look()['address'] == NETWORK + '.55' and fine(), 60)
        s.vps('/api/delete-peer', {'wg_ip': NETWORK + '.55', 'public_key': me['public_key']})
        wait(lambda: look()['state'] == 'gone' and not up())
        press('remove')
        assert all('client' not in i for i in web('/api/interfaces')['interfaces'])
        s.said('client: mất VPS, khởi động lại, đổi IP, bị xóa')
    finally:
        s.close()


def daily(folder, windows):
    """The rest of what the pages offer: devices, wake-up, journal, backups, addresses, keys, the sign-in of the Controller."""
    s, g, lan, store = ready(folder, windows)
    try:
        v, gone = s.vps, lambda peer: peer['public_key'] not in g.machine.interfaces()[g.interface]['peers']
        made = v('/api/create-peer', {'label': 'Điện thoại', 'gateway': g.ip, 'gateway_allowed': '0.0.0.0/0'})
        phone = s.peer(made['wg_ip'])
        assert v('/api/peer-config', phone)['config'] and wait(lambda: not gone(phone))
        v('/api/pause-peer', {**phone, 'pause': True})
        wait(lambda: gone(phone))
        v('/api/pause-peer', {**phone, 'pause': False})
        wait(lambda: not gone(phone))
        today = time.strftime('%Y-%m-%d', time.gmtime(time.time() + 7 * 3600))
        v('/api/device-limit', {**phone, 'last': today})
        for machine in (phone, {'wg_ip': g.ip, 'public_key': g.key}):
            assert v('/api/diagnose', machine)['steps']
        v('/api/change-address', {**phone, 'new_ip': NETWORK + '.88'})
        wait(lambda: NETWORK + '.88/32' in g.machine.networks(g.interface, phone['public_key']))
        v('/api/delete-peer', {**phone, 'wg_ip': NETWORK + '.88'})
        wait(lambda: gone(phone))
        s.said('thiết bị: tạo, QR, tạm khóa, hạn dùng, chẩn đoán, đổi IP, xóa')

        v('/api/wake', {'action': 'add', 'name': 'PC', 'mac': 'AA-BB-CC-DD-EE-01', 'gateway': g.ip})
        machine = s.extras('wake')['machines'][0]
        v('/api/wake', {'action': 'send', 'id': machine['id']})
        wait(lambda: s.extras('wake')['machines'][0]['state'] not in ('', 'Đang gửi…'))
        v('/api/wake', {'action': 'remove', 'id': machine['id']})
        assert v('/api/log-days', {'days': 30}) and v('/api/backup-now', {}) and v('/api/daily-backup', {'on': True, 'keep': 3})
        v('/api/default-gateway', {'wg_ip': g.ip})
        assert v('/api/own-keys', {'state': 'only'})['state'] == 'only'
        g.wait_ok()
        port = free_port()
        v('/api/gateway-port', {'wg_ip': g.ip, 'port': str(port)})
        wait(lambda: g.machine.interfaces()[g.interface]['port'] == port)
        v('/api/gateway-address', {'wg_ip': g.ip, 'new_ip': NETWORK + '.40'})
        wait(lambda: g.machine.interfaces()[g.interface]['addr'].startswith(NETWORK + '.40/'), 60)
        wait(lambda: s.peer(NETWORK + '.40')['public_key'] == g.key, 60)
        g.wait_ok()
        s.said('WoL, nhật ký, sao lưu VPS, khóa riêng, đổi port và IP của gateway')

        phone = Phone(v('/api/two-factor', {'action': 'start', 'password': PASSWORD})['secret'])
        v('/api/two-factor', {'action': 'on', 'code': phone.code()})
        other = type(v)(s.controller.port)
        assert other.refused('/api/login', {'username': 'admin', 'password': PASSWORD})['need_code']
        v('/api/two-factor', {'action': 'off', 'password': PASSWORD, 'code': phone.code()})
        v('/api/password', {'old': PASSWORD, 'password': PASSWORD + 'x'})
        other.login(PASSWORD + 'x')
        for path in ('/', '/settings', '/guide', '/guide.js', '/suite.js', '/ui.js', '/machine.js', '/extras.js', '/api/overview', '/api/traffic', '/api/release', '/api/wireguard', '/api/move', '/api/issued', '/api/gateway-ports', '/api/extras'):
            v(path)
        for path in ('/', '/guide', '/guide.js', '/suite.js', '/api/guide', '/api/suite', '/api/interfaces'):
            g.web(path)
        for path in ('/', '/console', '/database', '/interfaces', '/api/v1/interfaces', '/api/v1/peers?interface=' + g.interface, '/api/v1/gateway/check', '/settings/routes', '/settings/controller'):
            g.web(path, port=g.page)
        s.said('OTP và mật khẩu của Controller; mọi trang mở được')
    finally:
        s.close()


def mixed(folder, windows, before):
    """The version before this one still works with this one, in both directions. `before` is its source."""
    for sources in ({'controller': before}, {'agent': before}):
        part = Path(folder) / next(iter(sources))
        s, g, lan, store = ready(part, windows, **sources)
        try:
            s.link(g.ip, lan['wg_ip'], '%s/32,%s' % (lan['wg_ip'], RANGE))
            wait(lambda: s.applied(g.ip, lan['wg_ip'])['state'] == 'match' and RANGE in g.networks(lan))
            if 'controller' in sources:
                assert g.manual({'action': 'add', 'network': ONE, 'key': store['public_key']})['routes'][0]['state'] == 'on'
                time.sleep(3)
                assert s.applied(g.ip, store['wg_ip'])['state'] == 'match'  # Not taken for a mistake.
            else:
                s.vps('/api/agent-otp', {'action': 'require'})
                s.vps.refused('/api/agent-password', {'action': 'reset', 'wg_ip': g.ip, 'public_key': g.key})
                time.sleep(3)
                g.web.login()
            g.wait_ok()
            s.said('bản trước ở phía %s: đồng bộ bình thường' % next(iter(sources)))
        finally:
            s.close()


ODD = (None, '', 'x', -1, 0, 10 ** 30, True, False, [], {}, ['x'], {'a': 1}, 'é' * 300, '../../etc', "' OR 1=1 --", '<b>', '10.0.0.999', '\x00')
LEFT_OUT = ('/api/stop-managing', '/api/move-', '/api/interface-restart', '/api/suite/')  # They would end the pretended VPS.


def odd(folder, windows):
    """Every question of both pages with missing and wrong data: refused with a reason, never an error of the program."""
    s, g, lan, store = ready(folder, windows)
    try:
        root = Path(__file__).resolve().parents[2] / 'app/next'
        posts = lambda path: sorted(set(re.findall(r"'(/api/[a-z/-]+)'", (root / path).read_text('utf-8'))))
        good = {'wg_ip': lan['wg_ip'], 'public_key': lan['public_key'], 'gateway': g.ip, 'id': 1, 'action': 'x', 'interface': 'other', 'password': 'wrong password', 'network': RANGE, 'key': lan['public_key']}
        wrong, asked = [], 0

        def judge(web, path, body, **more):
            nonlocal asked
            asked += 1
            try:
                web(path, body, **more)
            except Refused as exc:
                if exc.status >= 500 or body is not None and not (isinstance(exc.answer, dict) and exc.answer.get('error')):
                    wrong.append((path, body, exc.status, exc.answer))
        for web, source in ((s.vps, 'controller/main.py'), (g.web, 'agent/nas_manager.py')):
            for path in posts(source):
                judge(web, path, None)
                if path.startswith(LEFT_OUT) or path in ('/api/logout', '/api/login', '/api/account'):
                    continue
                judge(web, path, {})
                for value in ODD:
                    judge(web, path, {field: value for field in good})
                for field in good:
                    judge(web, path, {k: v for k, v in good.items() if k != field})
        token = re.findall(r"'X-CSRF-Token':'([^']+)'", g.web('/database', port=g.page))[-1]
        for action in ('add', 'remove', 'x'):
            for value in ODD:
                judge(g.web, '/settings/routes', {'action': action, 'network': value, 'key': value}, port=g.page, X_CSRF_Token=token)
        assert not wrong, '%d sai: %s' % (len(wrong), wrong[:6])
        g.wait_ok()
        s.said('%d câu hỏi sai kiểu tới hai trang: không câu nào làm chương trình lỗi' % asked)
    finally:
        s.close()


ALL = [routes, sign_in, copies, client, daily, odd, mixed]
