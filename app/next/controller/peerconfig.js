"use strict";
// Shows one client configuration: QR code, text and download. The picture is drawn here and never stored.
// `again(list of gateways, home)` makes the same configuration with only those, or for use in the LAN of one of them; a shared link has no such choice.
function peerConfigNodes(p, note, again) {
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const nodes = [el("p", note, "muted")];
  const name = g => g.label ? `${g.label} (${g.wg_ip})` : g.wg_ip, inside = p.gateways.filter(g => !g.internet), out = p.gateways.find(g => g.internet);
  nodes.push(el("p", `Có ${p.gateways.length + 1} peer: VPS${p.gateways.length ? " và " + p.gateways.map(name).join(", ") : ""}.` + (out ? ` Internet đi qua ${name(out)}.` : "") + (inside.length ? ` ${inside.map(name).join(", ")} chỉ để liên lạc nội bộ. Muốn ra Internet qua đó, sửa trong ứng dụng WireGuard: chuyển 0.0.0.0/0 từ Allowed IPs của peer đang có sang peer đó.` : "")));
  if (out) nodes.push(el("p", `Đây là cấu hình tĩnh: nếu mất kết nối trực tiếp tới ${name(out)} (ví dụ NAT đổi), thiết bị KHÔNG tự chuyển Internet sang VPS mà sẽ mất mạng tới khi nối lại. Cần dự phòng thì mở ứng dụng WireGuard chuyển 0.0.0.0/0 sang peer VPS, hoặc dùng máy cài agent (Windows/NAS) để tự chuyển.`, "warn"));
  const dns = p.settings?.dns;
  if (dns && p.config.includes(dns + "/32")) nodes.push(el("p", `Dải ${dns}/32 được tự thêm vì đó là DNS của thiết bị, để tên miền luôn hỏi qua gateway. Không muốn thì đổi DNS trong Sửa thiết bị, ví dụ 1.1.1.1.`, "muted"));
  for (const h of p.names || []) if (nameTrouble(h)) nodes.push(el("p", `${name(h)}: ${nameTrouble(h)}`, "warn"));
  const taken = () => p.choices.some(g => !g.taken) ? p.choices.filter(g => g.taken).map(g => g.wg_ip) : null;
  if (again && p.homes.length) {
    const row = el("label", "Dùng ở đâu "), pick = el("select"), state = el("p", undefined, "warn"); state.hidden = true; pick.append(new Option("Mọi nơi", ""), ...p.homes.map(h => new Option(`Trong nhà, cùng mạng với ${h.label || h.wg_ip} (${h.lan})`, h.wg_ip))); pick.value = p.home; pick.style.maxWidth = "100%";
    row.style.cssText = "display:block;margin:0 0 10px"; row.append(pick); pick.onchange = async () => { pick.disabled = true; try { await again(taken(), pick.value); } catch (e) { state.textContent = e.message; state.hidden = false; pick.disabled = false; pick.value = p.home; } }; nodes.push(row, state);
  }
  if (p.home) nodes.push(el("p", "Bản này nối thẳng tới gateway trong mạng nhà, dùng khi router không cho quay lại IP public của chính nó. Thêm nó thành một tunnel thứ hai trên thiết bị: ở nhà bật tunnel này, ra ngoài bật tunnel kia. Đừng bật cả hai.", "warn"));
  if (p.missing.length) nodes.push(el("p", `Chưa có trong config: ${p.missing.join(", ")}, vì VPS chưa biết địa chỉ công khai của máy đó. Mở lại QR khi máy đó đã kết nối.`, "warn"));
  if (p.qr.side) {
    const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), back = document.createElementNS(ns, "rect"), path = document.createElementNS(ns, "path");
    for (const [k, v] of Object.entries({viewBox: `0 0 ${p.qr.side} ${p.qr.side}`, role: "img", "aria-label": "Mã QR của cấu hình", "shape-rendering": "crispEdges"})) svg.setAttribute(k, v);
    const long = p.qr.side > 105;  // Many gateways: more and smaller squares, so the picture is larger.
    svg.style.cssText = `display:block;width:min(100%,${long ? "80vh,520px" : "44vh,300px"});margin:0 auto 10px`;
    for (const [k, v] of Object.entries({width: p.qr.side, height: p.qr.side, fill: "#fff"})) back.setAttribute(k, v);
    path.setAttribute("d", p.qr.path); path.setAttribute("fill", "#000"); svg.append(back, path); nodes.push(svg);
    if (long) nodes.push(el("p", "Mã này nhiều ô vì cấu hình có nhiều gateway. Khó quét thì mở trên màn hình lớn, hoặc tải file.", "muted"));
  } else nodes.push(el("p", `Không tạo được mã QR: cấu hình dài ${new TextEncoder().encode(p.config).length} ký tự, mã QR chứa tối đa ${p.qr.longest}. Cấu hình đang có ${p.gateways.length} gateway, mỗi gateway thêm khoảng 150 ký tự. Bấm “Tải file config” rồi nhập file vào ứng dụng WireGuard, ${again && p.choices.some(g => !g.needed) ? "hoặc chọn bớt gateway cho mã này ở dưới" : "hoặc sửa thiết bị và bỏ bớt gateway hay dải mạng"}.`, "warn"));
  if (again && p.choices.some(g => !g.needed)) {
    const box = el("details"), make = el("button", "Tạo lại mã QR", "main"), marks = p.choices.map(g => {
      const row = el("label"), mark = el("input"); mark.type = "checkbox"; mark.checked = g.taken; mark.disabled = g.needed; mark.value = g.wg_ip; mark.style.cssText = "width:18px;height:18px;margin:0;flex:none";
      row.style.cssText = "display:flex;gap:10px;align-items:center;margin:8px 0"; row.append(mark, el("span", name(g) + (g.needed ? " · luôn có, vì thiết bị đang cần" : ""))); box.append(row); return mark;
    }), state = el("p", undefined, "warn");
    box.open = !p.qr.side || p.choices.some(g => !g.taken); state.hidden = true; make.type = "button";
    box.prepend(el("summary", `Chọn gateway cho mã QR này (${p.choices.filter(g => g.taken).length}/${p.choices.length})`), el("p", "Chỉ làm mã và file này ngắn lại. Quyền của thiết bị không đổi. Muốn dùng gateway khác thì tạo mã khác rồi quét lại.", "muted"));
    make.onclick = async () => { make.disabled = true; try { await again(marks.filter(m => m.checked).map(m => m.value), p.home); } catch (e) { state.textContent = e.message; state.hidden = false; make.disabled = false; } };
    box.append(make, state); nodes.push(box);
  }
  const text = el("details"), pre = el("pre", p.config), actions = el("div", undefined, "actions"), copy = el("button", "Sao chép"), save = el("button", "Tải file config", "main");
  pre.style.cssText = "white-space:pre-wrap;overflow-wrap:anywhere"; text.append(el("summary", "Xem nội dung config"), pre);
  copy.onclick = async () => { try { await navigator.clipboard.writeText(p.config); copy.textContent = "Đã chép"; } catch { text.open = true; getSelection().selectAllChildren(pre); copy.textContent = "Nhấn Ctrl+C"; } setTimeout(() => copy.textContent = "Sao chép", 1800); };
  save.onclick = () => { const a = el("a"); a.href = URL.createObjectURL(new Blob([p.config], {type: "text/plain"})); a.download = p.file; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); };
  copy.type = save.type = "button"; actions.append(copy, save); nodes.push(text, actions); return nodes;
}
// The DDNS name of a gateway leads somewhere else, or the router there gave it another port.
function nameTrouble(h) {
  if (h.state === "other") return `DDNS ${h.host} đang trỏ ${h.found ? "tới " + h.found : "vào chỗ trống"}, khác IP public Controller nhận được là ${h.seen}. Mã này dùng IP đó. Muốn dùng tên: cập nhật DDNS rồi tạo lại QR, hoặc sửa tay dòng Endpoint trên thiết bị.`;
  return h.shifted ? `Router ở đó dùng port public ${h.shifted}, khác port ${h.inside} của gateway. Dùng ở ngoài vẫn được; ở nhà thì hãy chọn Trong nhà ở dưới.` : "";
}
// Puts it on the page. `ask(list)` fetches it again with only those gateways.
function showPeerConfig(place, p, note, ask) {
  place.replaceChildren(...peerConfigNodes(p, note, async (only, home) => showPeerConfig(place, await ask({wg_ip: p.wg_ip, public_key: p.public_key, ...(only ? {only} : {}), home}), note, ask)));
}
