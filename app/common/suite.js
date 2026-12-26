"use strict";
// The "move to the next edition" card, shared by the VPS and NAS pages.
(() => {
  const box = document.getElementById("suite"); let signature = "", working = false;
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const bytes = n => n < 1048576 ? Math.max(1, Math.round(n / 1024)) + " KB" : (n / 1048576).toFixed(1) + " MB";
  const when = t => new Date(t * 1000).toLocaleString("vi-VN");
  async function call(path, body) {
    const r = await fetch("/api/suite" + path, body === undefined ? {cache: "no-store"} : {method: "POST", headers: {"X-Setup": "1", "Content-Type": "application/json"}, body: JSON.stringify(body)});
    const data = await r.json(); if (!r.ok) throw new Error(data.error || "Lỗi " + r.status); return data;
  }
  function button(text, busy, cls, action) {
    const b = el("button", text, cls);
    b.onclick = async () => {
      const all = [...box.querySelectorAll("button")], before = all.map(x => x.disabled); all.forEach(x => x.disabled = true); b.textContent = busy; note(""); working = true;
      try { const d = await action(); if (d) draw(d); } catch (e) { note(e.message, "bad"); }
      all.forEach((x, i) => x.disabled = before[i]); b.textContent = text; working = false;
    };
    return b;
  }
  function note(text, cls) { const n = box.querySelector("[data-note]"); if (n) { n.textContent = text; n.className = cls || ""; n.hidden = !text; } }
  async function restart(path, message) {
    await call(path, {}); note(message);
    for (let i = 0; i < 60; i++) {
      await new Promise(r => setTimeout(r, 1500));
      try { if (i > 1 && (await fetch("/ready", {cache: "no-store"})).ok) return location.reload(); } catch { /* restarting */ }
    }
    throw new Error("Chưa mở lại được sau 90 giây. Xem log container.");
  }
  const part = (title, text, ...nodes) => { const d = el("div"); d.style.margin = "0 0 18px"; d.append(el("h3", title), el("p", text), ...nodes); return d; };
  const actions = (...b) => { const d = el("div", undefined, "actions"); d.style.justifyContent = "flex-start"; d.append(...b); return d; };
  function results(test) {
    const ul = el("ul"); ul.style.cssText = "list-style:none;margin:0 0 12px;padding:0";
    for (const s of test.steps) { const li = el("li"); li.style.padding = "5px 0"; li.append(el("b", (s.ok ? "✓ " : "✕ ") + s.name, s.ok ? "ok" : "bad"), el("div", s.text)); ul.append(li); }
    return ul;
  }
  // This machine was set up as the wrong side, or changes its job.
  function modePart(d, second) {
    if (!d.other_mode) return [];
    const toAgent = d.other_mode === "agent", names = {controller: "VPS (Controller)", agent: "NAS (Agent)"}, message = el("p"); message.dataset.note = ""; message.hidden = true; message.setAttribute("role", "status");
    const go = button(`Đổi sang ${names[d.other_mode]}`, "Đang đổi…", "", async () => {
      if (!confirm(`Đổi máy này sang ${names[d.other_mode]}?\n\nTrang ${names[d.mode]} dừng lại và các interface do nó tạo bị tắt, nên thiết bị đang dùng chúng mất kết nối. Interface tạo ở nơi khác không bị đụng tới.\n\nDữ liệu được giữ, đổi lại là dùng tiếp.`)) return null;
      const r = await call("/mode", {mode: d.other_mode}), w = r.where;
      const text = [el("h2", "Đang đổi chế độ"), el("p", (d.other_data ? "Chế độ này đã dùng trước đây: đăng nhập bằng tài khoản cũ của nó." : "Chế độ này chưa cài: lấy mã cài đặt mới trong log của container.") + " Đợi khoảng 15 giây rồi mở:")];
      if (w.url) { const a = el("a", w.url); a.href = w.url; const p = el("p"); p.append(a); text.push(p); } else text.push(el("p", "Địa chỉ có trong log của container."));
      if (!toAgent) text.push(el("p", `Trang VPS chỉ mở trong chính máy đó. Từ máy khác, chạy trước: ssh -L ${w.port || "PORT"}:127.0.0.1:${w.port || "PORT"} USER@IP-MÁY-NÀY`));
      box.replaceChildren(...text); box.scrollIntoView(); done = true; return null;
    });
    const nodes = second ? [el("h3", "Đổi chế độ")] : [el("h2", "Đổi chế độ")];
    nodes.push(el("p", `Máy này đang là ${names[d.mode]}. Nếu cài nhầm, đổi sang ${names[d.other_mode]} ở đây, không cần sửa stack. Dữ liệu của hai chế độ được giữ riêng.`));
    if (!second) nodes.push(message);
    return [...nodes, actions(go)];
  }
  let done = false;
  function draw(d) {
    box.hidden = !d.enabled && !d.other_mode; if (box.hidden) return;
    if (!d.enabled) return box.replaceChildren(...modePart(d));
    const nodes = [el("h2", d.edition === "current" ? "Chuẩn bị chuyển sang 74" : "Đang chạy bản " + d.version)], message = el("p"); message.dataset.note = ""; message.hidden = true; message.setAttribute("role", "status");
    if (d.failed) nodes.push(el("p", d.failed, "bad"));
    if (d.edition === "current") {
      nodes.push(el("p", "Bản đang dùng vẫn chạy bình thường cho tới khi bạn bấm Chuyển."), message);
      const copy = button(d.copied_at ? "Sao chép lại" : "Sao chép dữ liệu", "Đang sao chép…", d.copied_at ? "" : "main", () => call("/prepare", {}));
      copy.disabled = !d.installed;
      nodes.push(part("1. Sao chép dữ liệu", !d.installed ? "Cài xong bản đang chạy rồi mới chuẩn bị được." : d.copied_at ? "Đã sao chép lúc " + when(d.copied_at) + "." : "Tài khoản, cài đặt và database được sao chép sang chỗ riêng. Bản gốc giữ nguyên.", actions(copy)));
      const test = button(d.test ? "Chạy thử lại" : "Chạy thử", "Đang chạy thử…", d.copied_at && !d.ready ? "main" : "", () => call("/test", {})); test.disabled = !d.copied_at;
      nodes.push(part("2. Chạy thử bản mới", d.test ? (d.test.ok ? "Đạt lúc " : "Chưa đạt lúc ") + when(d.test.at) + "." : "Bản mới chạy trên bản sao, chỉ đọc và không sửa WireGuard.", ...(d.test ? [results(d.test)] : []), actions(test)));
      const go = button("Chuyển sang 74", "Đang chuyển…", d.ready ? "main" : "", () => confirm("Chuyển sang bản 74?\n\nĐồng bộ dừng vài giây. Dữ liệu được sao chép lại lần cuối trước khi chuyển.") ? restart("/switch", "Đang chuyển, trang sẽ tự tải lại…") : null); go.disabled = !d.ready;
      nodes.push(part("3. Chuyển", d.ready ? "Nếu bản mới không khởi động được, bản cũ tự chạy lại." : "Mở sau khi chạy thử đạt, có hiệu lực 30 phút.", actions(go)));
      nodes.push(part("4. Dọn bản cũ", "Mở sau khi bản 74 chạy ổn định."));
    } else {
      nodes.push(el("p", d.trial ? "Đang theo dõi bản mới trong 30 giây đầu…" : "Bản mới chạy ổn định."), message);
      if (d.leftovers.length) {
        const names = d.leftovers.map(x => x.name), ul = el("ul"); d.leftovers.forEach(x => ul.append(el("li", `${x.name} · ${bytes(x.size)}`)));
        const old = d.back ? " Sau đó không quay về bản cũ được nữa." : "";
        nodes.push(part("Dọn bản cũ", "Các mục này trong /state không còn được dùng. Xóa là mất hẳn." + old, ul, actions(button("Xóa dữ liệu bản cũ", "Đang xóa…", "", () => confirm("Xóa hẳn: " + names.join(", ") + "?" + old) ? call("/clean", {names}) : null))));
      }
      if (d.back) nodes.push(part("Quay về bản cũ", "Dùng lại dữ liệu trước lúc chuyển. Thay đổi làm trên bản 74 sẽ không có ở bản cũ.", actions(button("Quay về bản cũ", "Đang quay về…", "quiet", () => confirm("Quay về bản cũ?\n\nThay đổi làm từ lúc chuyển sang 74 sẽ không có ở bản cũ.") ? restart("/back", "Đang quay về, trang sẽ tự tải lại…") : null))));
    }
    box.replaceChildren(...nodes, ...modePart(d, true));
  }
  async function load() {
    if (document.hidden || working || done) return;
    try { const r = await fetch("/api/suite", {cache: "no-store"}); if (!r.ok) { box.hidden = true; signature = ""; return; } const d = await r.json(), s = JSON.stringify(d); if (!working && s !== signature) { signature = s; draw(d); } } catch { /* restarting */ }
  }
  load(); setInterval(load, 5000);
})();
