"""What people do with the suite, one function for each part. All run on a NAS and on Windows, and need nothing of each other."""
import http.client
import json
from contextlib import closing
from pathlib import Path
import re
import socket
import sqlite3
import threading
import time

from harness import NETWORK, PASSWORD, Browser, Gateway, Phone, Refused, System, free_port, ready, wait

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


def exact(rows):
    """The pretended WireGuard receives 100000 and sends 90000 bytes per second."""
    for row in rows.values():
        received, sent, down, up = row[:4]
        assert received > 0 and sent > 0 and abs(down - 100000) < 8000 and abs(up - 90000) < 8000, rows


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

        live = web.listen('/api/flow', 4)
        assert set(live[-1][1]) == {'%s %s' % (name, p['wg_ip']) for p in look()['peers']}
        for at, rows in live[1:]:
            exact(rows)
        assert live[1][0] < 3 and live[3][0] - live[1][0] < 4, [at for at, _ in live]
        type(web)(laptop.port).refused('/api/flow')

        assert web('/api/settings')['rdp']['on'] is False and me['public_key'] not in s.vps('/api/issued')['rdp']
        assert 'cảnh báo' in web.refused('/api/rdp', {'on': True})['error']
        assert web('/api/rdp', {'on': True, 'agree': True})['rdp']['on']
        wait(lambda: s.vps('/api/issued')['rdp'].get(me['public_key']) == 3389)
        firewall, registry = (json.loads(Path(str(laptop.wireguard) + end).read_text('utf-8')) for end in ('.rules', '.registry'))
        assert {n: r[-1] for n, r in firewall.items() if 'RDP' in n} == {'WG Agent RDP TCP': 'remoteip=' + NETWORK + '.0/24', 'WG Agent RDP UDP': 'remoteip=' + NETWORK + '.0/24'}, firewall
        assert (registry['fDenyTSConnections'], registry['UserAuthentication']) == (0, 1)
        assert not web('/api/rdp', {'on': False})['rdp']['on']
        wait(lambda: me['public_key'] not in s.vps('/api/issued')['rdp'])
        firewall, registry = (json.loads(Path(str(laptop.wireguard) + end).read_text('utf-8')) for end in ('.rules', '.registry'))
        assert not any('RDP' in n for n in firewall) and (registry['fDenyTSConnections'], registry['UserAuthentication']) == (1, 0)
        web('/api/rdp', {'on': True, 'agree': True})
        s.said('client: tốc độ trực tiếp đúng; RDP bật, báo Controller, tắt trả lại như cũ')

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
        wait(lambda: not web('/api/settings')['rdp']['on'], 30)  # Without a VPN nobody may come in.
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
        short = v('/api/peer-config', {**phone, 'only': []})  # The gateway for the Internet stays in the code.
        assert short['qr']['path'] and [(c['wg_ip'], c['needed'], c['taken']) for c in short['choices']] == [(g.ip, True, True)] and not gone(phone)
        live = v.listen('/api/flow', 15)
        for _, now in live[1:]:
            exact(now['vps'])
        assert phone['wg_ip'] in live[-1][1]['gateways'][g.ip]
        exact(live[-1][1]['gateways'][g.ip])
        changes = len({json.dumps(now['gateways'][g.ip]) for _, now in live})
        assert changes >= 3, changes  # Every second while somebody looks.
        page = g.machine.web.listen('/api/v1/flow', 3, port=g.page)
        exact(page[-1][1])
        assert phone['public_key'] in page[-1][1]
        type(v)(v.port).refused('/api/flow')
        assert v('/api/issued')['rdp'] == {}
        s.said('tốc độ trực tiếp: VPS, gateway và trang agent đúng; mỗi giây một số mới')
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
        front = lambda: g.web('/console', port=g.page)
        wait(lambda: 'AA:BB:CC:DD:EE:01' in front() and 'Chưa bật lần nào' in front(), 30)
        v('/api/wake', {'action': 'send', 'id': machine['id']})
        wait(lambda: s.extras('wake')['machines'][0]['state'] not in ('', 'Đang gửi…'))
        assert 'Chưa bật lần nào' not in front()
        v('/api/wake', {'action': 'remove', 'id': machine['id']})
        wait(lambda: 'AA:BB:CC:DD:EE:01' not in front(), 30)
        assert v('/api/log-days', {'days': 30}) and v('/api/backup-now', {}) and v('/api/daily-backup', {'on': True, 'keep': 3})
        v('/api/default-gateway', {'wg_ip': g.ip})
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


def compat(folder, windows, before):
    """A version after 126 stays compatible with the one just before it (AGENTS.md). `before` is the previous
    version's source; here a previous-version agent reaches the current Controller, enrolls, and syncs cleanly."""
    system = System(folder, windows, agent=before)
    try:
        system.install()
        gateway = Gateway(system)
        request = gateway.request()
        system.vps('/api/approve', {'id': request['id'], 'approve': True, 'grant_all': True, 'wg_ip': '', 'label': 'NAS nhà'})
        made = wait(lambda: gateway.join_state(), what='interface mới')
        chosen = '%s|%s' % (made['interface'], made['wg_ip'])
        ask = lambda path, body=None: gateway.web('/install/' + path, body, port=made['page'])
        wait(lambda: ask('state'))
        ask('find', {'selection': chosen})
        result = ask('test', {'controller': '127.0.0.1', 'port': system.sync, 'key': '', 'selection': chosen,
                              'role': 'gateway', 'sync_interval': 2, 'persistent_keepalive': 2})
        assert result['ok'], result  # The previous-version agent enrolls and syncs with the newer Controller...
        assert all(step['ok'] for step in result['steps']), result  # ...every step, including the signed export.
        system.said('agent bản trước kết nạp và đồng bộ được với Controller mới (tương thích ngược)')
    finally:
        system.close()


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
                if path == '/api/flow':  # Goes on until the page is closed.
                    continue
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


def buttons(folder, windows):
    """The buttons that no other part presses, each with its result."""
    s, g, lan, store = ready(folder, windows)
    try:
        v, name = s.vps, g.interface
        assert v('/api/state')['step'] == 'done' and v('/api/overview') and v('/api/suite') and v('/api/traffic') and v('/api/release')
        for view in ('main', 'settings'):
            together = v('/api/together?' + view)
            assert together, view
        guest = type(v)(v.port)
        shared = v('/api/share-peer', {**lan, 'hours': 1, 'once': True})
        token = shared['path'].partition('#')[2]
        assert 'config' not in guest('/api/share', {'token': token}) and 'PrivateKey' in guest('/api/share', {'token': token, 'open': True})['config']
        guest.refused('/api/share', {'token': token, 'open': True})  # Only once.
        token = v('/api/share-peer', {**lan, 'hours': 24, 'once': False})['path'].partition('#')[2]
        assert all(guest('/api/share', {'token': token, 'open': True})['qr']['path'] for _ in range(2))
        v('/api/share-peer', {**lan, 'revoke': True})
        guest.refused('/api/share', {'token': token, 'open': True})
        gateway = s.peer(g.ip)
        assert v('/api/name-machine', {**gateway, 'label': 'Tên mới'})['label'] == 'Tên mới'
        assert v('/api/interface-relay', {'on': True})['relay'] and v('/api/wireguard')['relay'] and not v('/api/interface-relay', {'on': False})['relay']
        udp = free_port()
        assert v('/api/interface-port', {'port': udp})['udp_port'] == udp and v('/api/wireguard')['udp_port'] == udp
        v('/api/interface-restart', {})
        assert v('/api/wireguard')['running'] and lan['public_key'] in s.controller.interfaces()['vpntest']['peers']
        v('/api/clean-peers', {'wg_ips': []})
        assert v('/api/key', {})['code'].startswith('WGS1.')
        made = v('/api/backup-now', {})
        file = (made.get('files') or made.get('copies') or made['list'])[0]
        assert v('/api/backup-file', {'name': file['name'], 'password': 'mat khau file 1'})
        for kind in ('', '?mode=client'):
            assert v('/api/windows-package' + kind)
        moved = free_port()
        v('/api/settings', {'public_host': '127.0.0.1', 'port': str(moved), 'agents': '', 'web_public': False, 'web_allow': '', 'web_hosts': '', 'key': ''})
        assert v('/api/key', {})['key'] and wait(lambda: str(moved) in str(v('/api/overview')))
        v('/api/settings', {'public_host': '127.0.0.1', 'port': str(s.sync), 'agents': '', 'web_public': False, 'web_allow': '', 'web_hosts': '', 'key': ''})
        g.wait_ok()
        s.said('Controller: chia sẻ, đặt tên, relay, port, khởi động lại interface, sao lưu, gói Windows, đổi port đồng bộ')

        a, look = g.web, lambda: next(i for i in g.web('/api/interfaces')['interfaces'] if i['interface'] == name)
        udp = free_port()
        a('/api/tune', {'interface': name, 'listen_port': str(udp), 'keepalive': '5', 'vps': ''})
        wait(lambda: look()['listen_port'] == udp and look()['keepalive'] == 5 and look()['state'] == 'ok', 60)
        if not windows:
            a('/api/relay', {'interface': name, 'on': True})
            assert look()['relay']
            a('/api/relay', {'interface': name, 'on': False})
            assert not look()['relay']
        ask = lambda path, body=None, **more: a(path, body, port=look()['port'], **more)
        token = re.findall(r"'X-CSRF-Token':'([^']+)'", ask('/database'))[-1]
        control = lambda action: ask('/api/v1/agent/control', {'action': action}, X_CSRF_Token=token)
        for path in ('/', '/console', '/interfaces', '/settings/controller', '/api/v1/interfaces', '/api/v1/peers?interface=' + name, '/console/peers?interface=' + name, '/api/v1/gateway/check',
                     *('/api/v1/agent/' + n for n in ('status', 'debug', 'check', 'logs?limit=20', 'help'))):
            assert ask(path), path
        assert ask('/api/v1/agent/debug')['peers']
        inside = lambda name, body=None, **more: ask('/settings/machine/' + name, body, **({'X_CSRF_Token': token} if body else {}), **more)
        assert 'machineSettings' in ask('/settings.js') and 'machineSettings' in a('/settings.js') and '/settings.js' in ask('/database')
        found = inside('settings')
        assert found == a('/api/settings?interface=' + name) and a('/api/settings')['tunnel'] is None and found['tunnel']['listen_port'] == udp and found['tunnel']['keepalive'] == 5 and (found['rdp'] is not None) == windows and not found['two_factor'], found
        if windows:
            assert found['rdp']['at'] == [g.ip] and 'cảnh báo' in a.refused('/settings/machine/rdp', {'on': True}, port=look()['port'], X_CSRF_Token=token)['error']
            assert inside('rdp', {'on': True, 'agree': True})['rdp']['on']
            wait(lambda: v('/api/issued')['rdp'].get(g.key) == 3389)
            assert not inside('rdp', {'on': False})['rdp']['on']
        a.refused('/settings/machine/tune', {'listen_port': 'x', 'keepalive': '5'}, port=look()['port'], X_CSRF_Token=token)
        udp = free_port()
        assert inside('tune', {'listen_port': str(udp), 'keepalive': '5', 'vps': found['tunnel']['vps'], 'interface': 'other'})['ok'] and inside('settings')['tunnel']['listen_port'] == udp
        wait(lambda: v('/api/gateway-ports')['settings'][g.key]['keepalive'] == 5, 30)
        try:
            inside('tune', {'listen_port': str(udp), 'keepalive': '7', 'vps': ''})
        except (OSError, http.client.HTTPException):
            pass  # The program of this page starts again.
        wait(lambda: a('/api/settings?interface=' + name)['tunnel']['keepalive'] == 7 and look()['state'] == 'ok', 60)
        token = wait(lambda: re.findall(r"'X-CSRF-Token':'([^']+)'", ask('/database')))[-1]
        told = lambda: v('/api/gateway-ports')['settings'][g.key]
        wait(lambda: told()['keepalive'] == 7 and told()['vps'] == found['tunnel']['vps'] and told()['password_at'] == 0, 30)
        for wrong in ({'X_CSRF_Token': 'x'}, {}):
            a.refused('/settings/machine/password', {'old': PASSWORD, 'password': 'another good 2'}, port=look()['port'], **wrong)
        a.refused('/settings/machine/interfaces', port=look()['port'])
        a.refused('/settings/machine/password', {'old': 'wrong', 'password': 'another good 2'}, port=look()['port'], X_CSRF_Token=token)
        phone = Phone(inside('two-factor', {'action': 'start', 'password': PASSWORD})['secret'])
        assert inside('two-factor', {'action': 'on', 'code': phone.code()})['two_factor'] and inside('settings')['two_factor']
        assert not inside('two-factor', {'action': 'off', 'password': PASSWORD, 'code': phone.code()})['two_factor']
        assert inside('password', {'old': PASSWORD, 'password': 'another good 2'})
        assert inside('settings') and a('/api/interfaces')['step'] == 'interfaces'  # This browser stays signed in.
        type(a)(a.port).login('another good 2')
        wait(lambda: told()['password_at'] and not told()['otp'], 30)
        for words in ('keepalive tới thiết bị đổi từ 5 sang 7 giây', 'mật khẩu trang agent đã được đổi', *(['đã cho phép Remote Desktop', 'đã tắt Remote Desktop'] if windows else [])):
            # Audit is written by the web worker after the successful response.
            # Poll the production endpoint instead of racing the transaction commit.
            assert wait(lambda: words in json.dumps(v('/admin/v1/audit'), ensure_ascii=False), 10), words
        journal = json.dumps(v('/admin/v1/audit'), ensure_ascii=False)
        assert 'another good 2' not in journal + s.controller.log()
        s.said('agent: RDP, đăng nhập hai lớp, đổi mật khẩu ngay trong tab Cài đặt')
        control('stop')
        assert ask('/api/v1/agent/status')['paused']
        a.refused('/api/v1/agent/control', {'action': 'start'}, port=look()['port'], X_CSRF_Token='x')
        control('start')
        g.wait_ok()
        control('restart')
        g.wait_ok()
        page = look()['port']
        a('/api/remove', {'interface': name})
        assert look()['port'] is None and lan['public_key'] in g.machine.interfaces()[name]['peers']  # The devices stay.
        assert a('/api/add', {'interface': name, 'port': str(page)})['port'] == page
        g.wait_ok()
        a('/api/remove', {'interface': name})
        a('/api/delete-interface', {'interface': name})
        assert name not in g.machine.interfaces()
        s.said('agent: port, keepalive, mọi trang, tạm dừng, chạy lại, ngừng quản lý, thêm lại, xóa interface')
    finally:
        s.close()


def moving(folder, windows):
    """The Controller goes to another VPS, and its machines follow."""
    s, g, lan, store = ready(folder, windows)
    try:
        new = s.add('vps2', s.controller.program, WG_SUITE_STATE=str(s.folder / 'vps2'), WG_MODE='controller', WEB_PORT='PORT_OF_PAGE', WEB_BIND='127.0.0.1')
        new.start().account()
        old, web, port, udp = s.vps, new.web, free_port(), free_port()
        web.refused('/api/move-read', {'code': 'WGM1.x'})
        code = old('/api/move-code', {})['code']
        read = web('/api/move-read', {'code': code})['move']
        assert read['answers'] and read['interface'] == 'vpntest', read
        web.refused('/api/move-ask', {'public_host': '127.0.0.1', 'port': str(s.sync), 'udp': str(udp)})  # That is the old one.
        web('/api/move-ask', {'public_host': '127.0.0.1', 'port': str(port), 'udp': str(udp)})
        view = wait(lambda: (lambda m: m if m and m['stage'] == 'asked' else None)(old('/api/move')['move']), 40, 'yêu cầu chuyển')
        assert view['code'] == web('/api/move')['move']['code']
        found = wait(lambda: (lambda r: r if r['ok'] else None)(old('/api/move-check', {})), 40, 'kiểm tra VPS mới')
        old.refused('/api/move-approve', {'approve': True, 'code': '000'})
        assert old('/api/move-approve', {'approve': True, 'code': found['code']})['ok']
        wait(lambda: web('/api/state')['step'] == 'done', 60, 'VPS mới nhận dữ liệu')
        assert {p['wg_ip'] for p in web('/admin/v1/peers')['peers']} >= {lan['wg_ip'], store['wg_ip'], g.ip}
        wait(lambda: all(m['arrived'] for m in old('/api/move')['move']['machines']), 90, 'gateway sang VPS mới')
        old('/api/move-finish', {})
        wait(lambda: 'vpntest' not in s.controller.interfaces(), 40, 'VPS cũ tắt interface')
        assert old('/api/state')['step'] == 'moved'
        web('/api/create-peer', {'label': 'Sau khi chuyển', 'wg_ip': NETWORK + '.88'})
        key = wait(lambda: next((p['public_key'] for p in web('/admin/v1/peers')['peers'] if p['wg_ip'] == NETWORK + '.88'), None))
        wait(lambda: key in g.machine.interfaces()[g.interface]['peers'], 60, 'VPS mới điều khiển gateway')
        g.wait_ok()
        old.refused('/api/move-leave', {'confirm': 'x'})
        old('/api/move-leave', {'confirm': 'XOA'})
        wait(lambda: old('/api/state')['step'] == 'install', 40)
        s.said('chuyển VPS: mã, kiểm tra, đồng ý, gateway tự sang, kết thúc, xóa dữ liệu ở VPS cũ')
    finally:
        s.close()


class Lan:
    """The networks behind a gateway: a switch for each cable, and computers that are switched off. Like a real one, a
    network card has no IP address then. It only looks for its own MAC address in what everybody on the cable gets."""
    def __init__(self, machine, links, computers):
        self.computers, self.woken, self.seen = computers, {}, []  # Computers: {name: (cable, MAC)}.
        self.wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.wire.bind(('127.0.0.1', 0))
        self.wire.settimeout(0.5)
        self.file = Path(str(machine.wireguard) + '.lan')
        self.file.write_text(json.dumps({'port': self.wire.getsockname()[1], 'links': links}), encoding='utf-8')
        self.on = True
        threading.Thread(target=self.listen, daemon=True).start()

    def listen(self):
        while self.on:
            try:
                data = self.wire.recv(4096)
            except OSError:
                continue
            head, _, frame = data.partition(b'\n')
            cable, port = json.loads(head)
            self.seen.append((cable, port, frame))
            for name, (where, mac) in self.computers.items():
                if where == cable and b'\xff' * 6 + bytes.fromhex(mac.replace(':', '')) * 16 in frame:
                    self.woken[name] = self.woken.get(name, 0) + 1

    def forget(self):
        time.sleep(0.5)
        self.woken, self.seen = {}, []


def wake(folder, windows):
    """Wake-on-LAN from the page of the Controller to computers in the LAN of the gateway."""
    s, g, lan, store = ready(folder, windows)
    net = None
    try:
        v, port = s.vps, 'vEthernet (LAN)' if windows else 'eth0'  # So Windows calls the card of the LAN with Hyper-V.
        links = {port: '192.168.1.11/24', 'eth1': '192.168.7.1/24', 'docker0': '172.17.0.1/16'}
        # The second one has an address that does not belong to this LAN; it hangs on the same cable. The last one is behind a router.
        net = Lan(g.machine, links, {'PC': (port, 'aa:bb:cc:dd:ee:01'), 'PC 99.99.99.9': (port, 'aa:bb:cc:dd:ee:02'), 'TV': ('eth1', 'aa:bb:cc:dd:ee:03'), 'Container': ('docker0', 'aa:bb:cc:dd:ee:04'), 'Sau router': ('router', 'aa:bb:cc:dd:ee:05')})
        for name, (_, mac) in net.computers.items():
            v('/api/wake', {'action': 'add', 'name': name, 'mac': mac.upper().replace(':', '-'), 'gateway': g.ip})
        rows = lambda: {m['name']: m for m in s.extras('wake')['machines']}
        press = lambda name: v('/api/wake', {'action': 'send', 'id': rows()[name]['id']})
        front = lambda: g.web('/console', port=g.page)
        wait(lambda: all(mac.upper() in front() for _, mac in net.computers.values()), 30)

        times = []
        for name in ('PC', 'PC 99.99.99.9', 'TV'):
            net.forget()
            press(name)
            times.append(fast(lambda: net.woken.get(name)))
            wait(lambda: rows()[name]['state'] == 'Đã gửi tín hiệu bật')
            time.sleep(0.5)
            assert net.woken == {name: 6}, net.woken  # Three times to each of two ports, and nobody else.
            assert {(c, p) for c, p, _ in net.seen} == {(c, p) for c in (port, 'eth1') for p in (7, 9)}, net.seen  # No tunnel, no container.
        s.said('WoL: máy trong LAN nhận được, kể cả máy mang IP 99.99.99.9 cùng dây mạng; giây từ lúc bấm:', times)

        net.forget()
        press('Sau router')  # The packet does not pass a router. The gateway can only say that it was sent.
        press('Container')
        wait(lambda: rows()['Sau router']['state'] == 'Đã gửi tín hiệu bật' and rows()['Container']['state'] == 'Đã gửi tín hiệu bật')
        time.sleep(0.5)
        assert not net.woken, net.woken
        for name in ('PC', 'PC 99.99.99.9', 'TV'):
            press(name)
        wait(lambda: len(net.woken) == 3)
        press('PC')
        wait(lambda: net.woken['PC'] == 12)
        s.said('WoL: ba máy bấm liền nhau đều được bật; bấm lại thì gửi lại; máy sau router không nhận được')

        net.forget()
        g.restart()
        time.sleep(3)
        assert not net.woken, net.woken  # What was sent before is not sent again.
        g.machine.stop()
        press('PC')
        press('TV')
        v('/api/wake', {'action': 'remove', 'id': rows()['TV']['id']})
        assert rows()['PC']['state'] == 'Đang gửi…'
        g.machine.start()
        wait(lambda: net.woken.get('PC'), 50, 'gói WoL sau khi agent chạy lại')
        time.sleep(1)
        assert set(net.woken) == {'PC'}, net.woken  # The other one was taken off the list meanwhile.
        wait(lambda: g.web.login(PASSWORD))
        s.said('WoL: agent khởi động lại không gửi trùng; tắt rồi bật trong một phút vẫn gửi; máy đã xóa thì không')

        net.file.write_text(json.dumps({'port': 1, 'links': {}}), encoding='utf-8')
        if not windows:
            press('PC')
            wait(lambda: 'không gửi được vào mạng LAN nào' in rows()['PC']['state'])
            wait(lambda: 'không gửi được vào mạng LAN nào' in front())
        for wrong in ({'action': 'send', 'id': 999}, {'action': 'send'}, {'action': 'add', 'name': 'x', 'mac': '99.99.99.9', 'gateway': g.ip}, {'action': 'add', 'name': 'x', 'mac': 'aa:bb:cc:dd:ee:01', 'gateway': g.ip}, {'action': 'add', 'name': 'x', 'mac': 'aa:bb:cc:dd:ee:09', 'gateway': '10.66.0.99'}):
            v.refused('/api/wake', wrong)
        g.wait_ok()
        s.said('WoL: không có LAN thì báo lỗi ở cả hai trang; nhập sai bị từ chối kèm lý do')
    finally:
        if net:
            net.on = False
        s.close()


class Names:
    """A public DNS server that says what the test wants. A name that it does not know gets no answer at all."""
    def __init__(self, machine, **known):
        self.known, self.wire, self.on = {k.replace('_', '.'): v for k, v in known.items()}, socket.socket(socket.AF_INET, socket.SOCK_DGRAM), True
        self.wire.bind(('127.0.0.1', 0))
        self.wire.settimeout(0.5)
        Path(str(machine.wireguard) + '.dns').write_text(str(self.wire.getsockname()[1]))
        threading.Thread(target=self.listen, daemon=True).start()

    def listen(self):
        while self.on:
            try:
                data, sender = self.wire.recvfrom(1024)
            except OSError:
                continue
            at, parts = 12, []
            while data[at]:
                parts.append(data[at + 1:at + 1 + data[at]].decode())
                at += data[at] + 1
            address = self.known.get('.'.join(parts))
            if address is not None:
                records = b''.join(b'\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04' + socket.inet_aton(a) for a in address.split())
                self.wire.sendto(data[:2] + b'\x81\x80\0\x01' + bytes([0, len(address.split())]) + b'\0\0\0\0' + data[12:at + 5] + records, sender)


def home(folder, windows):
    """A DDNS name for the place of a gateway, and devices that are in the same LAN as it."""
    s, g, lan, store = ready(folder, windows)
    names = None
    try:
        v, seen = s.vps, '198.51.100.7:5555'  # What the VPS sees for every machine here.
        names = Names(s.controller, dung_example_net='203.0.113.1 198.51.100.7', lech_example_net='203.0.113.9', trong_example_net='')
        made = v('/api/create-peer', {'label': 'Điện thoại', 'gateway': g.ip, 'gateway_allowed': '0.0.0.0/0'})
        phone = s.peer(made['wg_ip'])
        open_ = lambda **more: v('/api/peer-config', {**phone, **more})
        place = lambda host: v('/api/gateway-host', {'wg_ip': g.ip, 'host': host})['host']
        line = lambda text: re.findall(r'PublicKey = %s\nEndpoint = (\S+)' % re.escape(g.key), text)[0]
        assert line(open_()['config']) == seen and not open_()['names']

        laptop = s.agent('laptop', windows=True)
        laptop.start().account()
        links = lambda machine, address: Path(str(machine.wireguard) + '.lan').write_text(json.dumps({'port': 1, 'links': {'Wi-Fi': address} if address else {}}), encoding='utf-8')
        links(laptop, '192.168.5.50/24')
        laptop.web('/api/join', {'mode': 'client', 'controller': '127.0.0.1', 'port': s.sync})
        request = wait(lambda: v('/api/requests')['requests'])[0]
        v('/api/approve', {'id': request['id'], 'approve': True, 'label': 'Laptop', 'gateway': g.ip, 'gateway_allowed': '0.0.0.0/0', 'dns': '1.1.1.1', 'wg_ip': '', 'relay': False})
        tunnel = wait(lambda: (lambda state: state if state.get('client') else None)(laptop.web('/api/join')), what='laptop vào VPN')['interface']
        wait(lambda: tunnel in laptop.interfaces())
        files = lambda: ' '.join(f.read_text('utf-8', 'replace') for f in Path(laptop.state).rglob('*') if f.suffix in ('.json', '.log')) + json.dumps(laptop.interfaces())

        assert place('Dung.Example.net') == {'host': 'dung.example.net', 'port': 0}
        assert line(open_()['config']) == 'dung.example.net:5555' and open_()['qr']['path']
        token = v('/api/share-peer', {**phone, 'hours': 1, 'once': False})['path'].partition('#')[2]
        assert line(type(v)(v.port)('/api/share', {'token': token, 'open': True})['config']) == 'dung.example.net:5555'
        assert place('dung.example.net:51999')['port'] == 51999 and line(open_()['config']) == 'dung.example.net:51999' and not open_()['names']

        for name in ('lech.example.net', 'trong.example.net'):
            place(name)
            said = open_()['names'][0]
            assert line(open_()['config']) == seen and (said['state'], said['seen']) == ('other', '198.51.100.7'), said
        assert 'lech.example.net trỏ' not in json.dumps(v('/admin/v1/audit'), ensure_ascii=False)  # Only the window of the QR code tells.
        place('im.example.net')  # No DNS server answers: the name is trusted.
        assert line(open_()['config']) == 'im.example.net:5555' and v('/api/gateway-ports')['hosts'][g.ip]['host'] == 'im.example.net'
        for wrong in ('nha', '-x.net', 'http://a.net', 'a.net:70000', 'a.net:x', '192.168.1.11', 'a b.net', 'x' * 300 + '.net', '11.11'):
            v.refused('/api/gateway-host', {'wg_ip': g.ip, 'host': wrong})
        v.refused('/api/gateway-host', {'wg_ip': '10.66.0.99', 'host': 'a.net'})
        place('dung.example.net')
        time.sleep(6)
        assert 'example.net' not in files() + g.machine.log(), 'tên DDNS không được sang agent'
        s.said('DDNS: ghi vào QR, file, link; chỉ khi lệch mới dùng IP public và báo ở cửa sổ QR; agent không nhận tên')

        links(g.machine, '192.168.1.11/24')
        g.restart()
        wait(lambda: open_()['homes'] == [{'wg_ip': g.ip, 'label': 'NAS nhà', 'lan': '192.168.1.11'}], 90, 'địa chỉ LAN của gateway')
        port = v('/api/gateway-ports')['ports'][g.ip]['port']
        inside = '192.168.1.11:%d' % port
        at_home = open_(home=g.ip)
        assert line(at_home['config']) == inside and at_home['file'].endswith('-nha.conf') and at_home['qr']['path']
        assert line(open_()['config']) == 'dung.example.net:5555' and line(open_(home='10.66.0.99')['config']) == 'dung.example.net:5555'
        way = lambda: laptop.interfaces()[tunnel].get('ep', {}).get(g.key, seen)
        near = lambda: next(p for i in laptop.web('/api/interfaces')['interfaces'] if i.get('client') for p in i['client']['peers'] if p['wg_ip'] == g.ip)['near']
        time.sleep(6)
        assert way() == seen and not near()  # Somewhere else.

        links(laptop, '192.168.1.50/24')
        times = [fast(lambda: way() == inside, 20), fast(near, 20)]
        links(laptop, '192.168.5.50/24')
        times.append(fast(lambda: way() == seen and not near(), 20))
        s.said('laptop: về nhà nối thẳng vào LAN, ra ngoài quay lại IP public; giây:', times)

        Path(str(laptop.wireguard) + '.still').write_text(json.dumps([inside]))  # Another house with the same numbers: nobody answers there.
        links(laptop, '192.168.1.50/24')
        wait(lambda: way() == inside, 20)
        wait(lambda: way() == seen, 40, 'quay lại IP public')
        time.sleep(8)
        assert way() == seen and not near()
        assert place('') is None and line(open_()['config']) == seen
        s.said('laptop: mạng lạ trùng số thì quay lại IP public; bỏ DDNS thì dùng IP như cũ')
    finally:
        if names:
            names.on = False
        s.close()


def route_diagnostics(folder, windows):
    """Signed jobs travel through real sync with simulated probe commands."""
    s, gateway, lan, store = ready(folder, windows)
    try:
        anonymous = Browser(s.vps.port)
        anonymous.refused('/api/route-create', {})
        anonymous.refused('/api/route-view', {})
        for action in ('trace-create', 'trace-view', 'device-ping'):
            anonymous.refused('/api/' + action, {})

        def supported():
            with closing(sqlite3.connect(database(s))) as con:
                if not con.execute("SELECT 1 FROM sqlite_master WHERE name='route_ping_capabilities'").fetchone():
                    return False
                return con.execute('SELECT 1 FROM route_ping_capabilities WHERE source=?', (gateway.ip,)).fetchone()

        wait(supported, what='gateway khai hỗ trợ chẩn đoán')
        rid = s.vps('/api/route-create', {'source': gateway.ip})['round']

        def measured():
            view = s.vps('/api/route-view', {'source': gateway.ip})
            assert view['round']['id'] == rid
            cells = {(c['source'], c['target']): c for c in view['cells']}
            controller = NETWORK + '.1'
            for target in (controller, '1.1.1.1', '8.8.8.8'):
                cell = cells[(gateway.ip, target)]
                assert cell['state'] == 'done', cell['state']
                assert cell['analysis']['loss'] == 0, cell['analysis']
            assert all(source == gateway.ip for source, _ in cells)
            assert lan['wg_ip'] not in view['sources'] and store['wg_ip'] not in view['sources']
            return True

        wait(measured, 90, 'đo từ gateway qua đồng bộ có chữ ký')
        assert 'Chẩn đoán route' in s.vps('/')
        s.vps.refused('/api/trace-create', {'source': gateway.ip, 'target': 'hostname.invalid'})
        trace = s.vps('/api/trace-create', {'source': gateway.ip, 'target': NETWORK + '.1'})
        result = wait(lambda: s.vps('/api/trace-view', trace)['result'], 45, 'Trace riêng')
        assert result['hops'] == [[None, None], [NETWORK + '.1', 18]]
        assert s.vps('/api/route-view', {'source': gateway.ip})['round']['id'] == rid
        devices = s.vps('/api/device-ping', {'start': 'yes'})
        assert devices['agents'][gateway.ip] == 'ready'
        def sample():
            rows = s.vps('/api/device-ping', {})['checks'].get(gateway.ip, {})
            return any(item.get('times') == [12, 12] for item in rows.values())
        wait(sample, 15, 'Ping từ gateway tới thiết bị')
        s.said('chẩn đoán: một nguồn có kết quả, hai đích Internet, yêu cầu chưa đăng nhập bị từ chối')
    finally:
        s.close()


ALL = [routes, sign_in, copies, client, daily, odd, compat, buttons, moving, wake, home, route_diagnostics]
