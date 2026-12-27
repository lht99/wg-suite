"use strict";
/* global $, el, call, busy, done, fail, copyRow, step */
// Parts of the settings page: how long the journal is kept, daily backups, sign-in with a phone, keys of the gateways,
// and computers that a gateway can switch on. Uses $, el, call, busy, done and fail of the page.
(() => {
  const DAYS = [[7, "7 ngày"], [30, "30 ngày"], [180, "6 tháng"]];
  const when = t => new Date(t * 1000).toLocaleString("vi-VN", {dateStyle: "short", timeStyle: "short"});
  const size = n => n < 1048576 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1048576).toFixed(1)} MB`;
  const style = "display:block;width:100%;margin-top:4px;font:inherit;padding:10px;border-radius:8px;border:1px solid #3a506c;background:#0e192a;color:#e4eaf4";
  const pick = (label, options, value) => { const row = el("label", label), select = el("select"); select.style.cssText = style; select.append(...options.map(([v, text]) => new Option(text, v))); select.value = String(value); row.append(select); row.input = select; return row; };
  const type = (label, kind, hint) => { const row = el("label", label), input = el("input"); input.type = kind; if (kind === "password") input.autocomplete = "off"; row.append(input, ...(hint ? [el("small", hint)] : [])); row.input = input; return row; };
  const act = (label, cls, wait, run) => { const b = el("button", label, cls); b.type = "button"; b.onclick = () => busy(b, wait, run); return b; };
  const line = (...nodes) => { const n = el("div", undefined, "actions"); n.append(...nodes); return n; };
  const digits = row => { row.input.inputMode = "numeric"; row.input.maxLength = 7; row.input.autocomplete = "one-time-code"; return row; };
  let shown = "";

  function backups(d) {
    const on = el("label", undefined, "check"), tick = el("input"), keep = pick("Giữ lại", [3, 7, 14, 30].map(n => [n, `${n} bản gần nhất`]), d.keep); tick.type = "checkbox"; tick.checked = d.on;
    on.append(tick, el("span", "Tự sao lưu mỗi ngày trên VPS này")); const save = async () => { await call("daily-backup", {on: tick.checked, keep: Number(keep.input.value)}); await draw(true); done("Đã lưu cài đặt tự sao lưu."); };
    const rows = d.files.map(f => { const row = el("div", undefined, "request nasRow"), info = el("div"), box = el("div"), get = act("Tải về", "", "Đang tải…", async () => {
      const password = prompt("Đặt mật khẩu cho file tải về (ít nhất 10 ký tự). Quên mật khẩu này thì không mở được file."); if (password === null) return; if (password.length < 10) throw new Error("Mật khẩu của file phải có ít nhất 10 ký tự.");
      const r = await fetch("/api/backup-file", {method: "POST", headers: {"X-Setup": "1", "Content-Type": "application/json"}, body: JSON.stringify({name: f.name, password})}); if (!r.ok) throw new Error((await r.json()).error || "Lỗi " + r.status);
      const a = el("a"); a.href = URL.createObjectURL(await r.blob()); a.download = f.name.replace(".tgz", ".wgbackup"); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); done("Đã tải " + a.download); });
      info.append(el("b", when(f.time)), el("small", `${f.name} · ${size(f.size)}`)); box.append(get); row.append(info, box); return row; });
    $("dailyBox").replaceChildren(on, keep, line(act("Sao lưu ngay", "", "Đang sao lưu…", async () => { await call("backup-now", {}); await draw(true); done("Đã sao lưu."); }), act("Lưu", "main", "Đang lưu…", save)),
      el("p", "File nằm trong thư mục dữ liệu, mục backups, không có mật khẩu, nên hãy giữ kín thư mục đó. VPS hỏng cả ổ đĩa thì các bản này mất theo: thỉnh thoảng hãy tải một bản về máy.", "hint"), ...rows, ...(rows.length ? [] : [el("p", "Chưa có bản nào. Bản đầu tiên được tạo trong ít phút.")]));
  }

  function phone(on) {
    const box = $("phoneBox");
    if (on) {
      const password = type("Mật khẩu hiện tại", "password"), code = digits(type("Mã 6 số trên điện thoại", "text"));
      const off = el("details"); off.append(el("summary", "Tắt đăng nhập hai lớp"), password, code, line(act("Tắt", "", "Đang tắt…", async () => { await call("two-factor", {action: "off", password: password.input.value, code: code.input.value}); await draw(true); done("Đã tắt đăng nhập hai lớp."); })));
      return box.replaceChildren(el("p", "✓ Đang bật. Mỗi lần đăng nhập cần mật khẩu và mã 6 số trên điện thoại.", "ok"), off);
    }
    const password = type("Mật khẩu hiện tại", "password"), start = el("details");
    start.append(el("summary", "Bật đăng nhập hai lớp"), el("p", "Cần ứng dụng xác thực trên điện thoại, ví dụ Google Authenticator, Microsoft Authenticator hoặc Aegis."), password, line(act("Hiện mã QR", "main", "Đang tạo…", async () => {
      const d = await call("two-factor", {action: "start", password: password.input.value}), code = digits(type("Mã 6 số mà ứng dụng hiện ra", "text")), ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), back = document.createElementNS(ns, "rect"), path = document.createElementNS(ns, "path");
      svg.setAttribute("viewBox", `0 0 ${d.qr.side} ${d.qr.side}`); svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "Mã QR cho ứng dụng xác thực"); svg.style.cssText = "display:block;width:min(100%,240px);margin:0 auto 12px";
      back.setAttribute("width", d.qr.side); back.setAttribute("height", d.qr.side); back.setAttribute("fill", "#fff"); path.setAttribute("d", d.qr.path); svg.append(back, path);
      const by = el("details"); by.append(el("summary", "Không quét được? Nhập khóa này vào ứng dụng"), copyRow(d.secret));
      box.replaceChildren(el("p", "1. Quét mã này bằng ứng dụng xác thực."), svg, by, el("p", "2. Nhập mã 6 số để bật."), code, line(act("Hủy", "quiet", "…", () => draw(true)), act("Bật", "main", "Đang bật…", async () => { await call("two-factor", {action: "on", code: code.input.value}); await draw(true); done("Đã bật đăng nhập hai lớp."); })),
        el("p", "Mất điện thoại thì dùng lệnh lấy lại mật khẩu trên VPS: lệnh đó cũng tắt đăng nhập hai lớp.", "hint")); code.input.focus();
    }))); box.replaceChildren(el("p", "Đang tắt. Nên bật nếu trang này mở ra Internet: người biết mật khẩu cũng không vào được."), start);
  }

  function keys(d) {
    const box = $("ownKeysBox"), rows = d.machines.map(m => el("p", `${m.own ? "✓" : "…"} ${m.label} · ${m.wg_ip}: ${m.own ? "khóa riêng" : m.old ? "khóa chung, cần nâng agent lên bản 113" : "khóa chung"}`, m.own ? "ok" : "warn"));
    const go = (label, state, question) => act(label, "main", "Đang lưu…", async () => { if (!confirm(question)) return; await call("own-keys", {state}); await draw(true); done("Đã lưu."); });
    const text = {"": "Các gateway đang dùng chung một khóa đăng ký. Lộ khóa ở một máy thì phải đổi khóa cho mọi máy.", moving: "Agent bản 113 tự nhận khóa riêng ở lần kết nối tới. Máy mới được duyệt cũng nhận khóa riêng.", only: "✓ Khóa đăng ký chung không còn vào được. Xóa một gateway là khóa của nó hết tác dụng."}[d.state];
    box.replaceChildren(el("p", text, d.state === "only" ? "ok" : ""), ...rows,
      ...(d.state === "" ? [line(go("Chuyển sang khóa riêng", "moving", "Chuyển các gateway sang khóa riêng?\n\nĐồng bộ không bị ngắt. Sau bước này đừng lùi VPS về bản cũ hơn 113: các gateway đã đổi khóa sẽ phải xin vào lại."))] : []),
      ...(d.state === "moving" ? [d.ready ? line(go("Ngừng nhận khóa chung", "only", "Ngừng nhận khóa đăng ký chung?\n\nMáy mới phải vào bằng cách gửi yêu cầu và được duyệt ở đây. Nhập tay khóa đăng ký sẽ không dùng được nữa.")) : el("p", "Khi mọi gateway đều có khóa riêng, ở đây có nút ngừng nhận khóa chung.", "hint")] : []));
  }

  function agentCodes(d) {
    const rows = d.machines.map(m => {
      const row = el("div"), again = act("Đặt lại OTP", "", "Đang gửi…", async () => { if (!confirm(`Đặt lại OTP trên agent ${m.label || m.wg_ip}?\n\nDùng khi mất điện thoại. Mã đang dùng bị xóa, mật khẩu giữ nguyên.` + (d.on ? " Lần đăng nhập tới phải quét mã QR mới." : ""))) return; await call("agent-otp", {action: "reset", wg_ip: m.wg_ip, public_key: m.public_key}); await draw(true); done("Đã gửi yêu cầu đặt lại OTP."); }); row.style.cssText = "display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center;justify-content:space-between;margin:0 0 10px";
      row.append(el("span", `${m.otp ? "✓" : "…"} ${m.label ? m.label + " · " : ""}${m.wg_ip}: ${m.otp ? "đang bật" : m.otp === false ? d.on ? "chưa thiết lập, sẽ phải quét QR ở lần đăng nhập tới" : "đang tắt" : "chưa báo, cần agent bản 114 đang kết nối"}`, m.otp ? "ok" : d.on ? "warn" : ""), ...(m.otp ? [again] : [])); return row; });
    $("agentOtpBox").replaceChildren(el("p", d.on ? "✓ Mọi agent phải dùng mã 6 số trên điện thoại khi đăng nhập. Không tắt được trên agent." : "Đang để mỗi agent tự chọn. Khi bắt buộc, agent nào chưa có phải quét QR ở lần đăng nhập tới; agent đã bật thì giữ nguyên mã đang dùng. Đồng bộ và VPN không bị ảnh hưởng.", d.on ? "ok" : ""), ...rows,
      line(act("Tắt trên mọi agent", "", "Đang gửi…", async () => { if (!confirm("Tắt đăng nhập hai lớp trên mọi agent?\n\nSau đó chỉ cần mật khẩu để vào trang agent. Mật khẩu không đổi. Agent đang mất kết nối sẽ tắt khi kết nối lại." + (d.on ? " Yêu cầu bắt buộc cũng được bỏ." : ""))) return; await call("agent-otp", {action: "off"}); await draw(true); done("Đã gửi yêu cầu tắt. Xem từng máy ở danh sách bên trên."); }),
        act(d.on ? "Thôi bắt buộc" : "Bắt buộc cho mọi agent", d.on ? "" : "main", "Đang lưu…", async () => { await call("agent-otp", {action: d.on ? "free" : "require"}); await draw(true); done(d.on ? "Các agent tự chọn bật hoặc tắt." : "Đã yêu cầu mọi agent bật đăng nhập hai lớp."); })));
  }

  function agentCopies(list) {
    $("agentBackupBox").replaceChildren(...list.map(b => {
      const row = el("div", undefined, "request nasRow"), info = el("div"), side = el("div"), copy = el("select"), name = b.label || b.wg_ip; copy.style.cssText = style + ";width:auto;max-width:100%"; copy.setAttribute("aria-label", "Bản sao lưu của " + name);
      copy.append(...b.copies.map(c => new Option(when(c.at), c.id))); info.append(el("b", b.label ? `${b.label} · ${b.wg_ip}` : b.wg_ip), el("small", b.copies.length ? `Bản gần nhất: ${when(b.copies[0].at)}` : "Chưa có bản nào. Cần agent bản 114 và interface do agent tạo.", b.copies.length ? "" : "warn"), ...(b.state ? [el("small", b.state, b.state.startsWith("Agent") ? "warn" : "ok")] : []));
      const back = act("Khôi phục cài đặt", "", "Đang gửi…", async () => { if (!confirm(`Đưa route thủ công, keepalive và thời hạn nhật ký của ${name} về bản ${copy.selectedOptions[0].text}?\n\nThay đổi làm sau bản đó sẽ mất. Khóa, IP và port không đổi.`)) return; await call("agent-restore", {id: Number(copy.value)}); await draw(true); done("Đã gửi bản sao lưu tới agent."); }); back.disabled = !b.connected;
      side.style.cssText = "display:flex;flex-wrap:wrap;gap:10px;align-items:center"; if (b.copies.length) side.append(copy, back); row.append(info, side); return row;
    }), el("p", "Hỏng hoặc thay máy: cài agent trên máy mới, chọn Tạo interface mới và gửi yêu cầu. Ở phần Chờ duyệt bên trên, chọn bản sao lưu của máy cũ rồi duyệt.", "hint"));
  }

  function logs(days) {
    const row = pick("Giữ nhật ký trong", DAYS, days);
    $("logBox").replaceChildren(row, line(act("Lưu", "main", "Đang lưu…", async () => {
      const wanted = Number(row.input.value); if (wanted < days && !confirm("Xóa ngay các dòng nhật ký cũ hơn thời hạn mới? Không lấy lại được.")) return;
      const r = await call("log-days", {days: wanted}); await draw(true); done(`Đã lưu.${r.deleted ? ` Đã xóa ${r.deleted} dòng cũ.` : ""}`); })));
  }

  let watching = 0;
  function computers(d) {
    const box = $("wakeBox"), rows = d.machines.map(m => {
      const row = el("div", undefined, "request nasRow"), info = el("div"), side = el("div"), on = act("Bật máy", "main", "Đang gửi…", async () => { await call("wake", {action: "send", id: m.id}); watching = Date.now() + 70000; await draw(true); });
      const away = act("Xóa", "quiet", "…", async () => { if (confirm(`Xóa ${m.name} khỏi danh sách?`)) { await call("wake", {action: "remove", id: m.id}); await draw(true); } });
      on.disabled = !!m.why; info.append(el("b", m.name), el("small", `${m.mac}${m.gateway ? " · qua " + (d.gateways.find(g => g.wg_ip === m.gateway)?.label || m.gateway) : ""}`), ...(m.why || m.state ? [el("small", m.why || m.state, m.why || m.state.startsWith("LỖI") ? "warn" : "ok")] : []));
      side.style.cssText = "display:flex;gap:10px"; side.append(away, on); row.append(info, side); return row;
    });
    const name = type("Tên máy", "text"), mac = type("Địa chỉ MAC của card mạng dây", "text", "Trên Windows: chạy getmac hoặc ipconfig /all."), via = pick("Gateway cùng mạng LAN với máy đó", d.gateways.map(g => [g.wg_ip, `${g.label} · ${g.wg_ip}${g.why ? " (chưa dùng được)" : ""}`]), d.gateways[0]?.wg_ip ?? ""), add = el("details");
    name.input.maxLength = 60; mac.input.placeholder = "AA:BB:CC:DD:EE:FF"; mac.input.spellcheck = false;
    add.append(el("summary", "Thêm máy"), name, mac, via, el("p", "Máy cần bật phải cắm dây mạng và đã bật Wake-on-LAN trong BIOS và trong card mạng.", "hint"), line(act("Thêm", "main", "Đang lưu…", async () => { await call("wake", {action: "add", name: name.input.value, mac: mac.input.value, gateway: via.input.value}); await draw(true); done("Đã thêm " + name.input.value); })));
    box.replaceChildren(...rows, ...(d.gateways.length ? [add] : [el("p", "Cần một gateway đang hoạt động ở cùng mạng LAN với máy cần bật.")]));
  }

  async function draw(force) {
    const d = await call("extras"), text = JSON.stringify(d); if (!force && text === shown) return;
    const before = shown ? JSON.parse(shown) : {}, changed = name => force || JSON.stringify(d[name]) !== JSON.stringify(before[name]); shown = text;
    if (changed("backup")) backups(d.backup); if (changed("two_factor")) phone(d.two_factor); if (changed("keys")) keys(d.keys); if (changed("log_days")) logs(d.log_days);
    if (changed("wake")) computers(d.wake); if (changed("agent_otp")) agentCodes(d.agent_otp); if (changed("agent_backups")) agentCopies(d.agent_backups);
  }
  const typing = () => document.activeElement?.closest("#agentBackupBox,#dailyBox,#phoneBox,#logBox,#wakeBox,#ownKeysBox");
  setInterval(() => { if (step !== "done" || document.hidden || typing() && Date.now() > watching) return; draw(false).catch(() => {}); }, 5000);
  const first = setInterval(() => { if (step === "done") { clearInterval(first); draw(true).catch(e => fail(e.message)); } }, 100);
})();
