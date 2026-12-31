"""Copy the shared agent of the suite into the Windows package and adapt the places that need Linux."""
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[1]
SUITE, OUT = ROOT / 'app', ROOT / 'windows' / 'app'
AGENT = OUT / 'agent'
LEFT_OUT = {'nas_gateway_rules.py', 'nas_rule_inventory.py', 'agent.log'}


def sub(path, *pairs):
    text = path.read_bytes().decode().replace('\r\n', '\n')
    for old, new in pairs:
        assert text.count(old) == 1, (path.name, text.count(old), old[:92])
        text = text.replace(old, new)
    path.write_bytes(text.encode())


def rename(path):
    """The pages talk about this computer."""
    text = path.read_bytes().decode()
    text = text.replace('NAS Agent', 'Windows Agent')
    text = re.sub(r'(^|[.!?>"\'`]\s*)NAS\b', r'\1Máy Windows', text, flags=re.M)
    text = re.sub(r'\bNAS\b', 'máy Windows', text).replace('trong DSM', 'trong Windows')
    # Drop the Linux-only "or run: sudo iptables ..." tails; Windows users get the Windows firewall step only.
    text = re.sub(r", hoặc chạy: sudo iptables[^']*ACCEPT' % \(port, port, port\)", "' % (port, port)", text)  # also drop the now-unused format arg
    text = re.sub(r' Nếu không dùng DSM: sudo iptables[^`]*?ACCEPT', '', text)
    path.write_bytes(text.replace('Kiểm tra container còn chạy.', 'Kiểm tra tác vụ WG-Agent trong Task Scheduler.').replace('log của container', 'file log').replace('log container', 'file log').encode())


if AGENT.exists():
    shutil.rmtree(AGENT)
shutil.copytree(SUITE / 'next' / 'agent', AGENT, ignore=lambda d, names: [n for n in names if n in LEFT_OUT or n == '__pycache__'])
for name in ('pairing_crypto.py', 'version.py', 'wg_tunnel.py', 'connection_code.py', 'suite.py', 'suite.js', 'guide.html', 'guide.js', 'latest.py', 'reset_password.py', 'totp.py', 'qr.py', 'flow.py', 'route_probe.py', 'peer_checks.py', 'sync_relay_frame.py', 'sync_stream.py'):
    if (SUITE / 'common' / name).exists():
        shutil.copy2(SUITE / 'common' / name, OUT / name)
common = {p.name for p in (SUITE / 'common').iterdir() if p.is_file()} - {'wg_forward.py', 'keep.py'}
missing = {n for n in common if n.endswith('.py') and not (OUT / n).exists()}
assert not missing, missing

NUMBER = re.search(r"^VERSION = '([A-Za-z0-9._-]+)'", (SUITE / 'common' / 'version.py').read_text(encoding='utf-8'), re.M)[1]
sub(OUT / 'version.py', ("VERSION = '%s'" % NUMBER, "VERSION = '%s-win'" % NUMBER))
sub(OUT / 'wg_tunnel.py', ('    """Windows opens its firewall here."""\n', '    """Windows opens its firewall for the new port here (the reserve happens earlier, in claim_port)."""\n    import win\n    try:\n        win.open_port(name, port)\n    except (OSError, subprocess.SubprocessError) as exc:\n        print("LỖI: không mở được Windows Firewall: " + type(exc).__name__, flush=True)\n'),
    ('    """Platform hook: reserve a UDP port for WireGuard before it binds (Windows). Elsewhere nothing to do."""\n',
     '    """Reserve the UDP port for WireGuard before it binds, so the Windows dynamic allocator cannot take it."""\n    import win\n    try:\n        if not win.claim(port):\n            print("CẢNH BÁO: chưa đặt trước được cổng UDP %s cho WireGuard trong Windows." % port, flush=True)\n    except (OSError, subprocess.SubprocessError) as exc:\n        print("CẢNH BÁO: không đặt trước được cổng UDP %s: %s" % (port, type(exc).__name__), flush=True)\n'),
    ('    """Platform hook: a short note on which program holds a UDP port (name/PID), or \'\' when it cannot be found."""\n    return \'\'\n',
     '    """Which program holds a UDP port, as Windows sees it."""\n    import win\n    try:\n        return win.port_holder(port)\n    except (OSError, subprocess.SubprocessError):\n        return \'\'\n'),
    ('    from the NAT service (which can grab a whole block after a reboot) and reserves it. Elsewhere it does nothing."""\n', '    from the NAT service (which can grab a whole block after a reboot) and reserves it. Elsewhere it does nothing."""\n    import win\n    try:\n        win.reclaim_port(port)\n    except (OSError, subprocess.SubprocessError):\n        pass\n'),
    ("    before = now()\n    if str(wanted) not in before:\n        run('ip', '-4', 'address', 'add', str(wanted), 'dev', name)\n    for old in before - {str(wanted)}:\n        run('ip', '-4', 'address', 'del', old, 'dev', name)\n    if str(wanted) not in now():  # Linux removes the others of a network together with its first address.\n        run('ip', '-4', 'address', 'add', str(wanted), 'dev', name)\n",
     '    if now() != {str(wanted)}:  # A tunnel of Windows gets its address when it starts. The agent puts the devices back.\n        restart(folder, name)\n'),
    ("def quick(action, path):\n", "def quick(action, path):\n    wg_forward.forget(path.stem)\n"),
    ('    provides a real one; elsewhere a leftover interface is a real interface, so there is nothing safe to clear."""\n    return False\n',
     '    provides a real one; elsewhere a leftover interface is a real interface, so there is nothing safe to clear."""\n    import win\n    cleared = False\n    for other, net in networks_in_use():\n        if net.overlaps(network):\n            try:\n                cleared = win.clear(other) or cleared\n            except (OSError, subprocess.SubprocessError):\n                pass\n    return cleared\n'),
    ('Hãy tạo interface bằng công cụ đang dùng (ví dụ WGDashboard) rồi quét lại.', 'Hãy cài WireGuard cho Windows từ wireguard.com rồi thử lại.'),
    ('Nhân hệ điều hành của máy này có thể chưa hỗ trợ WireGuard. ', ''),
    ("'Không tạo được rule forward và NAT cho %s. Kiểm tra iptables của máy.'", "'Không bật được chia sẻ mạng cho %s.'"))
sub(AGENT / 'main.py',
    ('import store\n', 'import runpy\n\nimport store\nimport win\n'),
    ("    os.execv(sys.executable, [sys.executable, '-B', '-u', str(HERE / 'main.py')])", "    os._exit(0)  # nas_manager starts it again at once."),
    ("    os.execv(sys.executable, [sys.executable, '-B', '-u', str(HERE / name)])", "    win.install()\n    sys.argv = [str(HERE / name)]\n    runpy.run_path(sys.argv[0], run_name='__main__')"))
sub(AGENT / 'nas_pair.py', ("if __name__ == '__main__' and sys.argv[1:] == ['check']:\n", "if __name__ == '__main__' and sys.argv[1:] == ['check']:\n    import win\n    win.install()\n"))
runner = AGENT / 'runner.py'
text = runner.read_bytes().decode()
start, end = text.index('def claim_interface(name):'), text.index('def active():')
text = text[:start] + '''def claim_interface(name):
    """Refuse a second controlling agent on this computer."""
    guard = win.one_per_name("wg-nas-agent-active-" + name)
    if guard is None:
        raise SystemExit("Đã có agent khác đang điều khiển " + name)
    return guard

''' + text[end:]
runner.write_bytes(text.encode())
sub(runner, ('import fcntl\n', 'import msvcrt\n'), ('    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)\n', '    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)\n'),
    ('import suite\nimport wg_tunnel\n', 'import suite\nimport wg_forward\nimport wg_tunnel\nimport win\n'),
    ('import nas_gateway_rules\nimport nas_rule_inventory\n', ''),
    ('            if self.path == "/gateway/rules":\n                return nas_rule_inventory.post(self, expected, STATE, agent.cfg, MODE)\n            if self.path == "/gateway":\n                return nas_gateway_rules.post(self, expected, STATE, agent.cfg, MODE)\n', ''),
    ('            if path == "/gateway":\n                return nas_gateway_rules.page(self, agent.cfg, STATE, MODE)\n            if path == "/gateway/rules":\n                return nas_rule_inventory.page(self, STATE, agent.cfg, MODE)\n', ''),
    ('INSPECTOR = nas_chain.Inspector(lambda: dict(nas_gateway_check.inspect(agent.cfg, STATE),\n                                              refused=wg_tunnel.refused(store.ROOT, agent.cfg["interface"])))',
     '''def inspection():
    """Sharing the network is only this program's job on interfaces that it made."""
    path = wg_tunnel.saved(store.ROOT).get(agent.cfg["interface"])
    network = path and wg_tunnel.forwarded(path)
    shared, reason = wg_forward.status(agent.cfg["interface"], network, fresh=True) if network else (None, "")
    return dict(nas_gateway_check.inspect(agent.cfg, STATE, forwarding="1"), shared=shared, reason=reason)

INSPECTOR = nas_chain.Inspector(inspection)'''))
sub(AGENT / 'nas_chain.py', ("    elif (report or {}).get('refused'):\n        add('Firewall / NAT', 'bad', 'Tường lửa của NAS đang chặn dải %s. Cho phép dải này trong DSM, xem hướng dẫn ở trang Tất cả interface.' % report['refused']['network'])\n    elif not (passed('iptables-legacy') or passed('iptables-nft')):\n        add('Firewall / NAT', 'warn', 'Không đọc được firewall. Thử Internet từ một client.')\n    else:\n        add('Firewall / NAT', 'unknown', 'Đọc được rule nhưng chưa thể kết luận. Thử Internet từ một client.')",
     "    elif report.get('shared') is None:\n        add('Chia sẻ Internet', 'unknown', 'Interface này không do agent tạo, hoặc bạn đã tắt chia sẻ. Thiết bị vẫn tới được máy này.')\n    elif report['shared']:\n        add('Chia sẻ Internet', 'ok', 'Đã bật forwarding và NAT của Windows.')\n    else:\n        add('Chia sẻ Internet', 'warn', 'Chưa bật được. ' + (report.get('reason') or 'Agent sẽ thử lại.') + ' Thiết bị vẫn tới được máy này.')"),
    ("add('Firewall / NAT', 'unknown', pending)", "add('Chia sẻ Internet', 'unknown', pending)"), ("f'Forwarding bật, đi ra qua {audit.get(\"egress\")}.'", "f'Máy này ra Internet qua {audit.get(\"egress\")}.'"))
sub(AGENT / 'nas_tabs.py', ("        'gateway': ('Internet và firewall', '/gateway'), 'install'", "        'install'"), ("    if selected == 'rules':  # Now part of the gateway page.\n        selected = 'gateway'\n", ''))
sub(AGENT / 'nas_manager.py',
    ("    print('MÃ CÀI ĐẶT:", "    print('MÃ CÀI ĐẶT:"),
    ("import wg_tunnel\n", "import wg_tunnel\nimport win\nimport win_routes\nnas_client.BESIDE = win_routes.beside\nnas_client.LET_IN = win.let_in\n"),
    ("'rules': wg_tunnel.rules_complete(store.ROOT, name) if name in own else None,", "'rules': wg_tunnel.rules_complete(store.ROOT, name) if name in own else None, 'why': wg_forward.reason(name), 'windows_firewall': firewall_view(name, own.get(name)) if name in managed else None,"),
    ("def scan():\n", '''def firewall_view(name, path):
    try:
        return win.firewall_view(name, str(path and wg_tunnel.network(path) or store.managed_network(store.saved_config(store.ROOT / name / 'agent.db') or {})))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def scan():
'''))
page = AGENT / 'nas_manager.html'
text = page.read_bytes().decode()
found = re.search(r'<details id="codeHelp" open>.*?</details>\n', text, re.S)
text = text.replace(found[0], '''<details id="codeHelp" open><summary>Lấy mã ở đâu?</summary>
<p>Trình cài đã mở sẵn trang này kèm mã. Nếu ô mã đang trống, mở PowerShell bằng quyền Administrator và chạy lệnh này; 8 số cuối là mã.</p><div id="codeCommand"></div>
<p>Mã được in lại mỗi 5 phút và mất hiệu lực khi tạo xong tài khoản.</p></details>
''')
text, count = re.subn(r'copyRow\(`for c in .*?`\)', lambda m: r'copyRow("Select-String -Path \"$env:ProgramData\\WG-Agent\\logs\\agent.log\" -Pattern \"#ma=\" | Select-Object -Last 1 -ExpandProperty Line")', text)
assert count == 1
text, count = re.subn(r'<p class="wrongSide">.*?</p>\n', '', text)
assert count == 1
page.write_bytes(text.encode())
sub(page, ('fact("Rule forward/NAT", i.rules ? "Đủ" : "Đang thiếu, sẽ tự tạo lại", i.rules ? "ok" : "warn")', 'fact("Chia sẻ Internet", i.rules ? "Đã bật" : "Chưa bật được. " + (i.why || "Agent sẽ thử lại."), i.rules ? "ok" : "warn")'),
    ('<summary>Tùy chọn: port, keepalive, rule</summary>', '<summary>Tùy chọn: port, keepalive, chia sẻ Internet</summary>'),
    ('Tạo rule forward và NAT cho interface mới. Thiết bị đi được vào mạng LAN của NAS và ra Internet qua NAS.', 'Chia sẻ mạng của máy này. Thiết bị đi được vào mạng LAN và ra Internet qua máy này. Bỏ chọn thì thiết bị chỉ tới được chính máy này.'),
    ('Trong WGDashboard trên NAS, bật interface có sẵn rồi bấm Quét lại', 'Bật tunnel trong ứng dụng WireGuard rồi bấm Quét lại'), ('Đã tạo bằng WGDashboard hoặc wg-quick.', 'Tunnel đang bật trong ứng dụng WireGuard.'))
sub(runner, ('            return result\n    interval', """            try:
                added, failed = win_routes.ensure(agent.cfg["interface"], agent.MANAGED_NETWORK)
                if added:
                    record_event("Đã thêm %d route /32 cho thiết bị" % added)
                if failed and not ROUTES_FAILED.is_set():
                    ROUTES_FAILED.set()
                    record_event("Không thêm được %d route /32" % failed)
                elif not failed:
                    ROUTES_FAILED.clear()
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                if not ROUTES_FAILED.is_set():
                    ROUTES_FAILED.set()
                    record_event("Không đọc được bảng route: " + type(exc).__name__)
            return result
    interval"""), ('import win\n', 'import win\nimport win_routes\nnas_routes.apply = win_routes.networks\n'),
    ('RESTART_REQUESTED = threading.Event()\n', 'RESTART_REQUESTED = threading.Event()\nROUTES_FAILED = threading.Event()\n'))
sub(runner, ('    guard = claim_interface(agent.cfg["interface"])  # Held until this process ends.\n', '''    guard = claim_interface(agent.cfg["interface"])  # Held until this process ends.
    try:  # Devices come from outside: their handshake, and then what they send through the tunnel.
        win.allow(agent.cfg["interface"], win.listening(agent.cfg["interface"]), agent.MANAGED_NETWORK)
    except (OSError, subprocess.SubprocessError) as exc:
        record_event("LỖI: không mở được Windows Firewall: " + type(exc).__name__)
'''))
setup = AGENT / 'nas_setup.py'
sub(setup, ('import version\n', 'import version\nimport win_legacy\n'), ('DRAFT = {} ', 'OLD = None  # The earlier agent of this tunnel, if there is one.\nDRAFT = {} '),
    ('    prepare()\n    def beat():', """    prepare()
    global OLD
    OLD = win_legacy.for_interface(INTERFACE) if INTERFACE else None
    if OLD and not OLD.get('unknown') and not DRAFT:
        try:
            DRAFT.update(clean_import(win_legacy.draft(OLD)))
        except Invalid:
            pass
    def beat():"""),
    ("'version': version.VERSION})", "'version': version.VERSION,\n                                    'old': {'task': OLD['task'], 'active': OLD['active'], 'unknown': OLD.get('unknown', False)} if OLD else None})"),
    ("        identity = TESTED['identity']\n        try:\n            nas_install.validate", """        identity = TESTED['identity']
        old = win_legacy.for_interface(identity['interface']) if mode == 'active' else None
        if old and old['active']:
            if not old['task']:
                raise Invalid('Agent cũ (win_gateway_agent.py) đang chạy bằng tay cho %s. Hãy đóng nó rồi thử lại.' % identity['interface'])
            if form.get('replace') != old['task']:
                raise Invalid('Agent cũ (tác vụ %s) đang quản lý %s. Tải lại trang rồi xác nhận thay thế.' % (old['task'], identity['interface']))
            if not win_legacy.stop(old):
                raise Invalid('Agent cũ chưa dừng hẳn. Đợi một phút rồi thử lại.')
            print('Đã dừng và tắt agent cũ: ' + old['task'], flush=True)
        try:
            nas_install.validate"""))
web = AGENT / 'nas_setup.html'
sub(web, ('$("stoppedName").textContent = selected()?.interface || "interface này";', '$("stoppedText").textContent = info.old?.active ? `Dừng và tắt agent cũ (tác vụ ${info.old.task}) để agent này thay thế. Muốn quay lại thì bật lại tác vụ đó.` : `Không còn agent nào khác đang điều khiển ${selected()?.interface || "interface này"}.` + (info.old?.unknown ? " Không tự kiểm tra được agent cũ trên máy này, hãy xem trong Task Scheduler." : "");'),
    ('<span>Không còn agent nào khác đang điều khiển <b id="stoppedName" style="display:inline"></b>.</span>', '<span id="stoppedText"></span>'),
    ('throw new Error("Hãy xác nhận không còn agent khác đang điều khiển interface này.");', 'throw new Error(info.old?.active ? "Hãy xác nhận thay thế agent cũ." : "Hãy xác nhận không còn agent khác đang điều khiển interface này.");'),
    ('await call("save", {mode: mode(), stopped: $("stopped").checked});', 'await call("save", {mode: mode(), stopped: $("stopped").checked, replace: info.old?.active ? info.old.task : ""});'),
    ('  const waiting = await call("pair");\n', """  if (info.old && !info.old.unknown && info.draft.has_key && !info.editing) {
    const i = selected(); facts([["ok", `${i.interface} · ${i.wg_ip}`, "Interface có sẵn trên máy này."], ["ok", "Đã đọc cài đặt của agent cũ", `Tác vụ ${info.old.task}${info.old.active ? " vẫn đang chạy" : " đã tắt"}. Dùng lại địa chỉ Controller và khóa, không cần xin duyệt.`]]);
    $("editTest").hidden = false; $("editTest").textContent = "Kiểm tra và thay thế agent cũ"; $("editTest").classList.add("main"); $("pair").classList.remove("main"); $("pair").textContent = "Xin duyệt từ Controller khác";
    return;
  }
  const waiting = await call("pair");
"""))
sub(AGENT / 'nas_manager.py', ('import win_routes\n', 'import win_legacy\nimport win_routes\n'),
    ('def delete_interface(form):', """def retire(form):
    \"\"\"The old tunnel after a move to another Controller: off, with its old agent, until it is switched on again.\"\"\"
    name = str(form.get('interface') or '')
    with LOCK:
        data, own = store.manager(), wg_tunnel.saved(store.ROOT)
        if name in own or any(i['interface'] == name for i in data['instances']) or name not in READER.interfaces():
            raise Invalid('Chỉ tắt được tunnel cũ mà trang này không quản lý.')
        if not any(i['interface'] in own and healthcheck.healthy(store.ROOT / i['interface']) for i in data['instances']):
            raise Invalid('Chưa có interface mới nào đang đồng bộ tốt. Hoàn tất kết nối với Controller mới trước.')
        old = win_legacy.for_interface(name) or {}
        if old.get('active') and not old.get('task'):
            raise Invalid('Agent cũ đang chạy bằng tay. Hãy đóng nó trước.')
        if old.get('active') and not win_legacy.stop(old):
            raise Invalid('Agent cũ chưa dừng hẳn. Đợi một phút rồi thử lại.')
        # Remembered first, so that it can be undone whatever happens next.
        write(dict(data, retired=[r for r in data.get('retired', []) if r['interface'] != name] + [{'interface': name, 'task': old.get('task', '') if old.get('active') else ''}]))
        if not win.switch_off(name):
            raise Invalid('Tunnel %s chưa tắt được. Hãy tắt nó trong ứng dụng WireGuard.' % name)
        READER.discovered_at = None
    print('Đã tắt tunnel cũ %s' % name, flush=True)
    return {'ok': True}


def bring_back(form):
    name = str(form.get('interface') or '')
    with LOCK:
        data = store.manager()
        item = next((r for r in data.get('retired', []) if r['interface'] == name), None)
        if item is None:
            raise Invalid('Tunnel này không do trang này tắt.')
        if not win.switch_on(name):
            raise Invalid('Tunnel %s chưa bật lại được. Hãy bật nó trong ứng dụng WireGuard.' % name)
        if item['task']:
            win_legacy.start(item['task'])
        write(dict(data, retired=[r for r in data['retired'] if r['interface'] != name]))
        READER.discovered_at = None
    print('Đã bật lại tunnel cũ %s' % name, flush=True)
    return {'ok': True}


def delete_interface(form):"""),
    ("'/api/relay': relay}", "'/api/relay': relay, '/api/retire': retire, '/api/bring-back': bring_back}"),
    ("{'step': 'interfaces', 'two_factor'", "{'step': 'interfaces', 'retired': [r['interface'] for r in store.manager().get('retired', [])], 'two_factor'"))
sub(AGENT / 'nas_manager.html', ('      use.append(label, pick);\n', """      use.append(label, pick);
      if (data.interfaces.some(x => x.own && x.port && x.state === "ok")) {
        const off = el("button", "Tắt tunnel cũ", "quiet");
        off.onclick = () => confirm(`Tắt ${i.interface} và agent cũ của nó?\\n\\nThiết bị đang kết nối qua ${i.interface} sẽ mất kết nối. Cấu hình được giữ, bật lại được ở trang này.`) && busy(off, "Đang tắt…", async () => { await call("retire", {interface: i.interface}); await load(); });
        use.append(off);
      }
"""),
    ('<div id="wayNew" hidden>', '<div id="wayNew" hidden><p id="moveNote" class="warn" hidden></p>'),
    ('  $("managed").replaceChildren(', """  const others = data.interfaces.filter(i => !i.own && !i.port && i.addresses?.length).map(i => i.interface);
  $("moveNote").hidden = !others.length;
  $("moveNote").textContent = `Chuyển ${others.join(", ")} sang Controller mới: máy nhận IP và khóa mới trên một interface mới, tunnel cũ vẫn chạy. Khi interface mới đồng bộ tốt, bấm Tắt tunnel cũ. Thiết bị phải dùng config mới từ Controller mới.`;
  for (const name of data.retired) { const row = el("div", "", "row"), info = el("div"), on = el("button", "Bật lại"); info.append(el("b", name), el("small", "Tunnel cũ, đang tắt")); on.onclick = () => confirm(`Bật lại ${name} và agent cũ của nó?`) && busy(on, "Đang bật…", async () => { await call("bring-back", {interface: name}); await load(); }); const use = el("div", "", "use"); use.append(on); row.append(info, use); rows.push([row, 0]); }
  $("managed").replaceChildren("""),
    ('  if (rows.length && rows.every(r => r[1]))', '  if (rows.length && rows.every(r => r[1]))'))
sub(AGENT / 'nas_manager.py', ('    for _ in range(40):  # Answer once', '    for _ in range(100):  # Looking for the earlier agent takes some seconds. Answer once'))
for path in list(AGENT.glob('nas_*.py')) + list(AGENT.glob('*.html')) + list(AGENT.glob('*.js')) + [runner]:
    rename(path)
for path in OUT.rglob('*.py'):
    compile(path.read_text(encoding='utf-8'), str(path), 'exec')
print('built', sum(1 for _ in OUT.rglob('*') if _.is_file()), 'files')

# The Controller hands out this package: a copy goes into the image.
INSIDE = SUITE / 'windows'
if INSIDE.exists():
    shutil.rmtree(INSIDE)
shutil.copytree(OUT.parent, INSIDE, ignore=lambda d, names: [n for n in names if n in ('tests', 'SHA256SUMS', '__pycache__')])
print('copied into the suite:', sum(1 for p in INSIDE.rglob('*') if p.is_file()), 'files')
