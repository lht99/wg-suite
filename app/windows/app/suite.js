"use strict";
// Shared handshake/traffic display. Rates are bytes per second, RX plus TX.
globalThis.WGTraffic = (() => {
  const samples = new WeakMap();
  function update(light, online, rate) {
    if (!light) return;
    const now = performance.now(), old = samples.get(light);
    if (old?.timer) clearTimeout(old.timer);
    rate = Number.isFinite(rate) && rate > 0 ? rate : 0;
    light.classList.toggle("lit", !!online);
    if (!online) {
      samples.delete(light);
      light.classList.remove("active");
      return;
    }
    const last = rate ? now : old?.last ?? -Infinity;
    const active = !!rate || !!old && now - last < 1500;
    const smooth = rate && old?.rate ? old.rate * 0.55 + rate * 0.45 : rate || (active ? old.rate : 0);
    const sample = {last, rate: smooth};
    samples.set(light, sample);
    light.classList.toggle("active", active);
    if (active && !rate) sample.timer = setTimeout(() => {
      if (samples.get(light) === sample) {
        light.classList.remove("active");
        sample.rate = 0;
      }
    }, Math.max(0, 1500 - (now - last)));
    if (active) {
      const level = Math.min(1, Math.log10(1 + smooth) / 6);
      light.style.setProperty("--traffic-period", (2.8 - 2.45 * level).toFixed(2) + "s");
      light.style.setProperty("--traffic-light", (0.65 + 0.65 * level).toFixed(2));
    }
  }
  return {update};
})();
// The "move to the next edition" card, shared by the VPS and NAS pages.
(() => {
  const box = document.getElementById("suite"); if (!box) return;
  let signature = "", working = false;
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
    const message = el("p"), names = d.leftovers.map(x => x.name), ul = el("ul"); message.dataset.note = ""; message.hidden = true; message.setAttribute("role", "status");
    d.leftovers.forEach(x => ul.append(el("li", `${x.name} · ${bytes(x.size)}`)));
    const nodes = [el("h2", "Dữ liệu cũ"), message, part("Dọn dữ liệu cũ", "Các mục này trong /state không còn được dùng. Xóa là mất hẳn.", ul, actions(button("Xóa dữ liệu cũ", "Đang xóa…", "", () => confirm("Xóa hẳn: " + names.join(", ") + "?") ? call("/clean", {names}) : null)))];
    box.replaceChildren(...nodes, ...modePart(d, true));
  }
  async function load() {
    if (document.hidden || working || done) return;
    try { const r = await fetch("/api/suite", {cache: "no-store"}); if (!r.ok) { box.hidden = true; signature = ""; return; } const d = await r.json(), s = JSON.stringify(d); if (!working && s !== signature) { signature = s; draw(d); } } catch { /* restarting */ }
  }
  load(); setInterval(load, 5000);
})();
