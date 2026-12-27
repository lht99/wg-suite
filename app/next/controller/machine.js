"use strict";
// For one machine of the table: what is wrong with it, how much it sent per day, and its last day. Uses make, vps, notice and
// showDialog of the page.
const byteText = n => { const units = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return `${n.toFixed(i && n < 100 ? 1 : 0)} ${units[i]}`; };

function machineDialog(title, nodes) {
  document.getElementById("configTitle").textContent = title;
  document.getElementById("configBody").replaceChildren(...nodes);
  const dialog = document.getElementById("configDialog"); if (!dialog.open) dialog.showModal();
}
const machineTitle = p => p.label ? `${p.label} · ${p.wg_ip}` : p.wg_ip;

async function showDiagnosis(p) {
  const title = "Chẩn đoán " + machineTitle(p); machineDialog(title, [make("p", "muted", "Đang kiểm tra…")]);
  const d = await vps("diagnose", {wg_ip: p.wg_ip, public_key: p.public_key}), again = make("button", "", "Kiểm tra lại"); again.type = "button"; again.onclick = () => run(() => showDiagnosis(p));
  const verdict = make("p", "", d.verdict); verdict.style.cssText = `font-weight:600;color:${d.ok ? "#8dd9b5" : "#ff9c9c"}`;
  machineDialog(title, [verdict, ...d.steps.map(s => {
    const row = make("div"), mark = make("span", "", s.ok ? "✓" : s.ok === null ? "•" : "✕"), text = make("div"); row.style.cssText = "display:grid;grid-template-columns:24px 1fr;padding:8px 0;border-bottom:1px solid #314158;overflow-wrap:anywhere";
    mark.style.color = s.ok ? "#8dd9b5" : s.ok === null ? "#ffd18c" : "#ff9c9c"; mark.setAttribute("aria-label", s.ok ? "Đạt" : s.ok === null ? "Lưu ý" : "Lỗi"); const words = make("div", "muted", s.text); text.append(make("b", "", s.name), words); row.append(mark, text); return row;
  }), again]);
}

async function showTraffic(p) {
  const d = await vps("traffic"), row = d.machines[p.public_key], title = "Lưu lượng " + machineTitle(p);
  if (!row) return machineDialog(title, [make("p", "muted", "Chưa có số liệu. VPS bắt đầu ghi từ bản 113, mỗi phút một lần khi máy có truyền dữ liệu.")]);
  const sum = list => list.reduce((a, b) => a + b, 0), last = d.days - 1, date = i => new Date((d.first + i * 86400) * 1000).toLocaleDateString("vi-VN", {day: "2-digit", month: "2-digit", timeZone: "UTC"});
  const top = Math.max(1, ...row.down.map((v, i) => v + row.up[i])), ns = "http://www.w3.org/2000/svg", W = 600, H = 200, step = W / d.days, svg = document.createElementNS(ns, "svg"), told = make("p", "muted");
  const say = i => { told.textContent = `${date(i)}: ↓ ${byteText(row.down[i])} · ↑ ${byteText(row.up[i])}`; };
  svg.setAttribute("viewBox", `0 0 ${W} ${H + 22}`); svg.setAttribute("role", "img"); svg.setAttribute("aria-label", `Lưu lượng ${d.days} ngày qua`); svg.style.cssText = "display:block;width:100%;height:auto;margin:10px 0";
  const shape = (tag, values, text) => { const n = document.createElementNS(ns, tag); for (const [k, v] of Object.entries(values)) n.setAttribute(k, v); if (text) n.textContent = text; svg.append(n); return n; };
  for (const part of [0.5, 1]) { shape("line", {x1: 0, x2: W, y1: H - part * (H - 16), y2: H - part * (H - 16), stroke: "#314158"}); shape("text", {x: 2, y: H - part * (H - 16) - 4, fill: "#aab9ce", "font-size": 11}, byteText(top * part)); }
  for (let i = 0; i < d.days; i++) {
    const down = row.down[i] / top * (H - 16), up = row.up[i] / top * (H - 16), x = i * step + step * 0.15, width = step * 0.7;
    if (down) shape("rect", {x, width, y: H - down, height: down, fill: "#3987e5"}); if (up) shape("rect", {x, width, y: H - down - up - (down ? 2 : 0), height: up, fill: "#1baf7a"});
    const hit = shape("rect", {x: i * step, width: step, y: 0, height: H, fill: "transparent"}); hit.addEventListener("pointerenter", () => say(i)); hit.addEventListener("click", () => say(i));
    if (i % 7 === last % 7) shape("text", {x: Math.min(W - 16, i * step + step / 2), y: H + 16, fill: "#aab9ce", "font-size": 11, "text-anchor": "middle"}, date(i));
  }
  shape("line", {x1: 0, x2: W, y1: H, y2: H, stroke: "#5b6f8a"}); say(last);
  const legend = make("p"), key = (color, text) => { const s = make("span", "", "■ "); s.style.color = color; legend.append(s, text); };
  key("#3987e5", `Tải xuống ${byteText(sum(row.down))}   `); key("#1baf7a", `Tải lên ${byteText(sum(row.up))}`);
  const table = make("details"), rows = make("table"); table.append(make("summary", "", "Xem số liệu từng ngày"), rows); const head = rows.insertRow(); for (const t of ["Ngày", "Tải xuống", "Tải lên"]) head.append(make("th", "", t));
  for (let i = last; i >= 0; i--) if (row.down[i] || row.up[i]) { const r = rows.insertRow(); for (const t of [date(i), byteText(row.down[i]), byteText(row.up[i])]) r.insertCell().textContent = t; }
  machineDialog(title, [make("p", "muted", `${d.days} ngày qua, gồm cả phần đi thẳng tới gateway.`), legend, svg, told, table]);
}

const lastDay = until => new Date((until - 1 + 7 * 3600) * 1000);
const lastDayText = until => lastDay(until).toLocaleDateString("vi-VN", {timeZone: "UTC"});
function showLimit(p, until) {
  const input = make("input"), save = make("button", "primary", "Lưu"), never = make("button", "", "Không giới hạn"), quick = make("div", "row"), actions = make("div", "row"); input.type = "date"; input.setAttribute("aria-label", "Ngày dùng cuối cùng"); if (until) input.value = lastDay(until).toISOString().slice(0, 10);
  for (const days of [1, 7, 30, 90]) { const b = make("button", "", `${days} ngày`); b.type = "button"; b.onclick = () => { input.value = new Date(Date.now() + 7 * 3600000 + days * 86400000).toISOString().slice(0, 10); }; quick.append(b); }
  const send = last => run(async () => { await vps("device-limit", {wg_ip: p.wg_ip, public_key: p.public_key, last}); document.getElementById("configDialog").close(); await refresh(); notice(last ? "Đã đặt hạn dùng." : "Đã bỏ hạn dùng."); });
  save.type = never.type = "button"; save.onclick = () => input.value ? send(input.value) : input.focus(); never.onclick = () => send(""); actions.append(save, never); quick.style.margin = actions.style.margin = "12px 0"; input.style.cssText = "font-size:16px;padding:8px";
  machineDialog("Hạn dùng của " + machineTitle(p), [make("p", "muted", "Hết ngày này thiết bị tự bị tạm khóa. Quyền và config được giữ; đặt ngày mới là dùng lại được, không cần quét QR lại."), input, quick, actions]);
}
