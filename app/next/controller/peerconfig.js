"use strict";
// Shows one client configuration: QR code, text and download. The picture is drawn here and never stored.
function peerConfigNodes(p, note) {
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const nodes = [el("p", note, "muted")];
  const name = g => g.label ? `${g.label} (${g.wg_ip})` : g.wg_ip, inside = p.gateways.filter(g => !g.internet), out = p.gateways.find(g => g.internet);
  nodes.push(el("p", `Có ${p.gateways.length + 1} peer: VPS${p.gateways.length ? " và " + p.gateways.map(name).join(", ") : ""}.` + (out ? ` Internet đi qua ${name(out)}.` : "") + (inside.length ? ` ${inside.map(name).join(", ")} chỉ để liên lạc nội bộ. Muốn ra Internet qua đó, sửa trong ứng dụng WireGuard: chuyển 0.0.0.0/0 từ Allowed IPs của peer đang có sang peer đó.` : "")));
  if (p.missing.length) nodes.push(el("p", `Chưa có trong config: ${p.missing.join(", ")}, vì VPS chưa biết địa chỉ công khai của máy đó. Mở lại QR khi máy đó đã kết nối.`, "warn"));
  if (p.qr.side) {
    const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), back = document.createElementNS(ns, "rect"), path = document.createElementNS(ns, "path");
    for (const [k, v] of Object.entries({viewBox: `0 0 ${p.qr.side} ${p.qr.side}`, role: "img", "aria-label": "Mã QR của cấu hình", "shape-rendering": "crispEdges"})) svg.setAttribute(k, v);
    svg.style.cssText = "display:block;width:min(100%,44vh,300px);margin:0 auto 10px";
    for (const [k, v] of Object.entries({width: p.qr.side, height: p.qr.side, fill: "#fff"})) back.setAttribute(k, v);
    path.setAttribute("d", p.qr.path); path.setAttribute("fill", "#000"); svg.append(back, path); nodes.push(svg);
  } else nodes.push(el("p", "Cấu hình quá dài để tạo mã QR. Hãy tải file."));
  const text = el("details"), pre = el("pre", p.config), actions = el("div", undefined, "actions"), copy = el("button", "Sao chép"), save = el("button", "Tải file config", "main");
  pre.style.cssText = "white-space:pre-wrap;overflow-wrap:anywhere"; text.append(el("summary", "Xem nội dung config"), pre);
  copy.onclick = async () => { try { await navigator.clipboard.writeText(p.config); copy.textContent = "Đã chép"; } catch { text.open = true; getSelection().selectAllChildren(pre); copy.textContent = "Nhấn Ctrl+C"; } setTimeout(() => copy.textContent = "Sao chép", 1800); };
  save.onclick = () => { const a = el("a"); a.href = URL.createObjectURL(new Blob([p.config], {type: "text/plain"})); a.download = p.file; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); };
  copy.type = save.type = "button"; actions.append(copy, save); nodes.push(text, actions); return nodes;
}
