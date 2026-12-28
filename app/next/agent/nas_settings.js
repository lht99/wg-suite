"use strict";
// The settings of this computer: Remote Desktop, codes of a phone, password. The main page and the settings of every
// interface show the same parts; the ports belong to one interface and are only shown there. `call(path, body)` asks the program of the main page.
(() => {
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text) n.textContent = text; if (cls) n.className = cls; return n; };
  const line = (...parts) => { const n = el("div", "", "msActions"); n.append(...parts); return n; };
  const field = (label, type, complete) => { const row = el("label", label), input = el("input"); input.type = type; input.autocomplete = complete; if (type === "text") { input.inputMode = "numeric"; input.maxLength = 7; } row.append(input); row.input = input; return row; };
  // How to add this account to the app on the phone. Also on the sign-in page.
  window.picture = d => {
    const ns = "http://www.w3.org/2000/svg", make = (tag, values) => { const n = document.createElementNS(ns, tag); for (const [k, v] of Object.entries(values)) n.setAttribute(k, v); return n; };
    const image = make("svg", {viewBox: `0 0 ${d.qr.side} ${d.qr.side}`, role: "img", "aria-label": "Mã QR cho ứng dụng xác thực"}), by = el("details"), secret = el("code", d.secret); image.style.cssText = "display:block;width:min(100%,240px);margin:0 auto 12px"; secret.style.cssText = "overflow-wrap:anywhere;user-select:all";
    image.append(make("rect", {width: d.qr.side, height: d.qr.side, fill: "#fff"}), make("path", {d: d.qr.path})); by.append(el("summary", "Không quét được? Nhập khóa này vào ứng dụng"), secret);
    return [el("p", "Quét mã này bằng ứng dụng xác thực trên điện thoại, ví dụ Google Authenticator, Microsoft Authenticator hoặc Aegis."), image, by];
  };
  const CSS = `.ms{border-top:1px solid #304057;margin:0;padding:4px 0}.ms:first-of-type{border-top:0}.ms>summary{font-size:16px;color:#e4eaf4;padding:12px 0;margin:0;cursor:pointer}.ms>summary span{color:#9baac0;font-weight:400}.ms>summary .on{color:#6ee7a0}
.ms p{margin:0 0 12px}.ms label{display:block;margin:0 0 14px}.ms input{display:block;box-sizing:border-box;width:100%;max-width:420px;margin-top:6px;font:inherit;font-size:16px;background:#0e192a;color:#e4eaf4;border:1px solid #3a506c;border-radius:8px;padding:9px 11px}
.msActions{display:flex;flex-wrap:wrap;gap:10px;margin:4px 0 14px}.msActions button{min-height:42px;padding:8px 16px}.msActions .go{background:#12664f;border-color:#24876c}.msBad{color:#ffb4b4}.msWarn{border:1px solid #8a6a24;background:#2b2413;color:#ffd18c;border-radius:9px;padding:12px;margin:0 0 12px}.msWarn ul{margin:8px 0 0;padding-left:20px}.msWarn li{display:list-item;list-style:disc;border:0;padding:3px 0}`;
  let styled = false;
  window.machineSettings = (box, call) => {
    if (!styled) { styled = true; document.head.append(el("style", CSS)); }
    const part = title => {
      const all = el("details", "", "ms"), head = el("summary", title + " "), state = el("span"), body = el("div"), bad = el("p", "", "msBad"); bad.setAttribute("role", "alert"); bad.hidden = true; head.append(state); all.append(head, bad, body);
      const act = (label, cls, wait, run) => { const b = el("button", label, cls); b.type = "button"; b.onclick = async () => { b.disabled = true; b.textContent = wait; bad.hidden = true; try { await run(); } catch (e) { bad.textContent = e.message; bad.hidden = false; } finally { b.disabled = false; b.textContent = label; } }; return b; };
      return {all, body, act, say: (text, on) => { state.textContent = "· " + text; state.className = on ? "on" : ""; }};
    };
    const ports = part("Port, keepalive và địa chỉ VPS"), desk = part("Remote Desktop (RDP)"), phone = part("Đăng nhập hai lớp"), word = part("Đổi mật khẩu trang agent"); let shown = "";
    const old = field("Mật khẩu hiện tại", "password", "current-password"), fresh = field("Mật khẩu mới, ít nhất 10 ký tự, không dấu", "password", "new-password"), again = field("Nhập lại mật khẩu mới", "password", "new-password");
    word.body.append(old, fresh, again, line(word.act("Đổi mật khẩu", "go", "Đang đổi…", async () => {
      if (fresh.input.value !== again.input.value) throw new Error("Hai lần nhập mật khẩu không giống nhau.");
      await call("password", {old: old.input.value, password: fresh.input.value}); for (const f of [old, fresh, again]) f.input.value = ""; word.say("đã đổi, các trình duyệt khác phải đăng nhập lại", true); word.all.open = false;
    })));
    box.replaceChildren(ports.all, desk.all, phone.all, word.all);
    ports.all.hidden = true;
    function drawDesk(d) {
      desk.all.hidden = !d; if (!d) return; const {act, body} = desk, at = d.at.map(a => d.port === 3389 ? a : `${a}:${d.port}`); desk.say(d.on ? "đang bật" : d.refusal ? "không dùng được" : "đang tắt", d.on);
      const send = async order => drawDesk((await call("rdp", order)).rdp);
      if (d.on) return body.replaceChildren(el("p", `Trên máy khác trong VPN, mở Remote Desktop Connection (mstsc), nhập ${at.join(" hoặc ") || "IP VPN của máy này"}, đăng nhập bằng tài khoản và mật khẩu Windows của máy này. Mã PIN không dùng được.`), line(act("Tắt RDP", "", "Đang tắt…", () => send({on: false}))));
      if (d.refusal) return body.replaceChildren(el("p", d.refusal));
      body.replaceChildren(el("p", "Bật để máy khác trong VPN điều khiển được máy này. Controller sẽ thấy máy này cho phép RDP."), ...(d.before ? [el("p", "Remote Desktop của Windows đang bật sẵn. Nút này chỉ thêm rule cho dải VPN.")] : []), line(act("Bật RDP", "go", "…", async () => {
        const warn = el("div", "", "msWarn"), list = el("ul"); warn.setAttribute("role", "alert");
        for (const text of ["Ai ở trong VPN mà biết tài khoản và mật khẩu Windows của máy này thì điều khiển được toàn bộ máy: xem file, cài phần mềm, đọc dữ liệu.", "Máy khác trong VPN bị nhiễm mã độc có thể dò mật khẩu. Hãy đặt mật khẩu Windows dài, khó đoán.", "Agent chỉ mở tường lửa cho dải VPN, không mở ra Internet. Đừng tự chuyển tiếp port RDP trên router.", "Xong việc thì quay lại đây tắt."]) list.append(el("li", text));
        warn.append(el("b", "Nguy cơ khi bật RDP"), list); body.replaceChildren(warn, line(act("Tôi hiểu, bật RDP", "go", "Đang bật…", () => send({on: true, agree: true})), act("Để tắt", "", "…", async () => drawDesk(d))));
      })));
    }
    function drawPhone(on, must) {
      const {act, body} = phone, password = field("Mật khẩu hiện tại của trang agent", "password", "current-password"), code = field("Mã 6 số trên điện thoại", "text", "one-time-code"), send = order => call("two-factor", order); phone.say(on ? "đang bật" : "đang tắt", on);
      if (on && must) return body.replaceChildren(el("p", "Controller đang yêu cầu đăng nhập hai lớp cho mọi agent nên không tắt ở đây được. Mất điện thoại thì đặt lại từ Controller."));
      if (on) return body.replaceChildren(el("p", "Mỗi lần đăng nhập cần mật khẩu và mã 6 số trên điện thoại."), password, code, line(act("Tắt", "", "Đang tắt…", async () => { await send({action: "off", password: password.input.value, code: code.input.value}); drawPhone(false, must); })));
      body.replaceChildren(el("p", "Không bắt buộc. Khi bật, người biết mật khẩu cũng không vào được nếu không có điện thoại của bạn."), password, line(act("Hiện mã QR", "go", "Đang tạo…", async () => {
        const d = await send({action: "start", password: password.input.value});
        body.replaceChildren(...window.picture(d), code, line(act("Bật", "go", "Đang bật…", async () => { await send({action: "on", code: code.input.value}); drawPhone(true, must); }), act("Hủy", "", "…", async () => drawPhone(false, must))),
          el("p", "Mất điện thoại: trên Controller bấm Thiết bị → Khác → Mật khẩu, OTP agent. Đăng nhập hai lớp cũng được tắt.")); code.input.focus();
      })));
    }
    function drawPorts(d) {
      ports.all.hidden = !d; if (!d) return; const {act, body} = ports; ports.say(`UDP ${d.listen_port} · keepalive ${d.keepalive ?? "—"} giây`);
      const port = field("Port WireGuard (UDP)", "text", "off"), keep = field("Keepalive tới thiết bị (giây)", "text", "off"), vps = field("Địa chỉ VPS (WireGuard)", "url", "off"); vps.input.type = "text"; vps.input.spellcheck = false; port.input.value = d.listen_port; keep.input.value = d.keepalive ?? 2; vps.input.value = d.vps; vps.hidden = !d.vps;
      body.replaceChildren(port, keep, vps, el("p", "Số keepalive nhỏ như 2 giữ đường kết nối luôn mở và nối lại nhanh hơn, nhưng điện thoại tốn pin hơn. Chỉ sửa địa chỉ VPS khi VPS chuyển sang IP hoặc tên miền khác. Port UDP đổi được cả từ Controller: mục Gateway → Đổi port UDP."), line(act("Lưu", "go", "Đang lưu…", async () => {
        const order = {listen_port: port.input.value.trim(), keepalive: keep.input.value.trim(), vps: vps.input.value.trim()};
        if (order.listen_port !== String(d.listen_port) && !confirm("Đổi port?\n\nNhớ mở port UDP mới trên firewall và router của máy này. Thiết bị có địa chỉ cũ của máy này có thể phải sửa config.")) return;
        const same = now => now && String(now.listen_port) === order.listen_port && String(now.keepalive) === order.keepalive;
        try { await call("tune", order); } catch (e) { if (!(e instanceof TypeError) && !e.away) throw e; }  // A new keepalive starts the program of this page again, in the middle of its answer.
        for (let i = 0; i < 40; i++) { await new Promise(r => setTimeout(r, 700)); try { const now = (await call("settings")).tunnel; if (same(now)) { drawPorts(now); return ports.say(`đã lưu · UDP ${now.listen_port} · keepalive ${now.keepalive} giây`, true); } if (i > 5) break; } catch { /* It is starting. */ } }
        throw new Error("Chưa thấy giá trị mới được áp dụng. Tải lại trang để xem.");
      })));
    }
    // Drawn again only when something else changed it, so that nobody loses what they are typing.
    return async () => { const d = await call("settings"), key = JSON.stringify(d); if (key === shown) return; shown = key; drawPorts(d.tunnel); drawDesk(d.rdp); drawPhone(d.two_factor, d.otp_required); };
  };
})();
