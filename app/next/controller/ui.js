"use strict";
const $ = id => document.getElementById(id);
const base = "/controller/admin/v1";
const formatTime = value => value ? new Date(value * 1000).toLocaleString("vi-VN", {timeZone: "Asia/Ho_Chi_Minh"}) + " GMT+7" : "—";
let peers = [];
let presence = {};
// The kind of machine an agent runs on, from the version it reports.
function spell(v) { v = v || ""; return {version: v.replace("-win", ""), machine: v.endsWith("-win") ? "Windows" : v ? "NAS" : ""}; }
function agentOf(ip) { return spell(lastHealth?.gateways.find(g => g.wg_ip === ip)?.agent_version); }
// Where the VPS sees an agent: the public address of its router.
function addressOf(ip) {
  const g = lastHealth?.gateways.find(g => g.wg_ip === ip), at = g?.seen_from, seen = g?.handshake_age_seconds;
  if (!at || seen == null || seen > 180) return {title: "IP công khai", text: "Chưa có IP public", note: ""};
  return {title: at.public ? "IP công khai" : "IP kết nối", text: at.ip, note: [`UDP ${at.port}`, !at.public && "mạng nội bộ", seen == null ? "chưa bắt tay" : seen > 180 && `lần cuối ${formatAge(seen)}`].filter(Boolean).join(" · ")};
}
function nameOf(ip) { return peers.find(p => p.wg_ip === ip)?.label || (agentOf(ip).machine ? `${agentOf(ip).machine} ${ip}` : ip); }
function applyPeerFilters() {
  const gateway = $("filterGateway").value, state = $("filterPresence").value, text = $("filterText").value.trim().toLowerCase();
  let visible = 0, total = 0;
  for (const row of $("peerRows").querySelectorAll("tr[data-peer]")) {
    const p = presence[row.dataset.peer] || {state: "unknown", gateways: []};
    const status = row.querySelector("[data-source-status]");
    if (status) renderSources(status, p);
    const endpoint = row.querySelector(".peerEndpoint");
    if (endpoint) endpoint.textContent = p.public_ip && p.state === "online" ?
      p.public_ip : "Chưa có IP public";
    const button = row.querySelector("[data-gateways]");
    if (button) {
      const managed = Object.values(presence).filter(other => other.gateways.includes(row.dataset.peer)).length;
      const names = p.gateways.map(nameOf).join(", ");
      const label = button.dataset.gateways === "manager" ? `${managed} thiết bị đi qua` : names || "Chưa chọn";
      setText(button, label); button.title = `${label} · Bấm để xem và sửa`;
    }
    const using = row.querySelector("[data-using]");
    if (using) {
      const lines = Object.entries(p.routes || {}).filter(([, a]) => a.state !== "old" && (a.state !== "match" || a.configured !== row.dataset.peer + "/32" || a.manual?.length)), sends = through.get(row.dataset.key), key = JSON.stringify([sends?.gateway, sends?.through]) + JSON.stringify(lines.map(([ip, a]) => [nameOf(ip), a.state, a.using, a.problem, a.manual]));
      if (using.dataset.key !== key) { using.dataset.key = key; using.replaceChildren(...lines.map(([ip, a]) => { const [words, cls] = APPLIED[a.state], line = make("small", cls ? "state-" + cls : "", `Trên ${nameOf(ip)}: ${a.present ? networks(a.using, row.dataset.peer) : "—"} ${words}${a.manual?.length ? " · " + byHand({...a, peer: row.dataset.peer}).join(" · ") : ""}`); line.title = `${nameOf(ip)} · đã lưu: ${networks(a.configured, row.dataset.peer)}${a.problem ? " · " + a.problem : ""}`; return line; }), ...(sends ? [make("small", "", `Đi qua ${nameOf(sends.gateway)}: ${networks(sends.through)}`)] : [])); }
    }
    row.hidden = Boolean((text && !row.dataset.search.includes(text)) || (gateway && row.dataset.peer !== gateway && !p.gateways.includes(gateway)) || (state && p.state !== state));
    total++; if (!row.hidden) visible++;
  }
  window.dispatchEvent(new Event("peer-presence"));
  $("peerFilterCount").textContent = `${visible}/${total}`;
}
$("filterGateway").onchange = applyPeerFilters;
$("filterPresence").onchange = applyPeerFilters;
$("filterText").oninput = applyPeerFilters;
let noticeTimer = 0;
function notice(message, error = false) {
  $("notice").textContent = message;
  $("notice").style.color = error ? "#ff9c9c" : "#8dd9b5";
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { $("notice").textContent = ""; }, error ? 15000 : 6000);
}
$("notice").onclick = () => { $("notice").textContent = ""; };
async function api(path, method = "GET", body, etag) {
  const headers = {"X-Admin-Request": "1"};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (etag) headers["If-Match"] = etag;
  const res = await fetch(base + path, {method, headers, credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body)});
  if (res.status === 401) { location.reload(); throw new Error("Phiên đăng nhập đã hết."); }
  let data;
  try { data = await res.json(); }
  catch { throw new Error(`HTTP ${res.status}: phản hồi không phải JSON. Kiểm tra phiên Cloudflare Access.`); }
  if (!res.ok) {
    if (res.status === 412) throw new Error("Dữ liệu đã đổi. Đóng chi tiết thiết bị rồi mở lại để tải bản mới.");
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  const revision = res.headers.get("X-Admin-Revision");
  return {data, etag: revision || res.headers.get("ETag")};
}
function cell(row, value) {
  const td = document.createElement("td"); td.textContent = String(value); row.appendChild(td); return td;
}
function option(select, value, text) {
  const el = document.createElement("option"); el.value = value; el.textContent = text; select.appendChild(el);
}
function renderSources(node, p) {
  node.classList.add("statusSources");
  const existing = new Map([...node.children].map(item => [item.dataset.sourceKey, item]));
  if (!node.children.length) node.replaceChildren();
  let index = 0;
  function source(label, kind, state, rate, gateway, proofMs, traffic) {
    let item = existing.get(gateway);
    if (!item) {
      item = document.createElement("span");
      item.dataset.sourceKey = gateway;
      const dot = document.createElement("span"), flow = document.createElement("span");
      const caption = document.createElement("span");
      item.append(dot, flow, caption);
    }
    existing.delete(gateway);
    item.className = "sourceStatus " + kind;
    const [dot, flow, caption] = item.children;
    dot.className = "presenceDot " + (state || "unknown");
    flow.classList.add("presenceTraffic");
    WGTraffic.update(flow, traffic, rate?.[0], rate?.[1]);
    flow.title = "Lưu lượng RX/TX";
    const description = state === "online" ? "Đã kết nối" : state === "offline" ? "Mất kết nối" : "Chưa xác nhận";
    item.title = label + " · " + description;
    const text = label + (state === "unknown" || !state ? " ?" : "");
    if (caption.textContent !== text) caption.textContent = text;
    let ms = item.querySelector("[data-ping-gateway]");
    if (gateway) {
      if (!ms) {
        ms = document.createElement("small");
        ms.dataset.pingGateway = gateway;
        item.append(ms);
      }
      ms.dataset.pingOnline = String(state === "online");
      ms.dataset.proofMs = Number.isFinite(proofMs) ? Math.min(999, Math.round(proofMs)) + " ms" : "";
      if (state !== "online" || !ms.textContent) ms.textContent = "-";
    }
    if (node.children[index] !== item) node.insertBefore(item, node.children[index] || null);
    index++;
  }
  if (p.controller_state) source("VPS", "controller", p.controller_state, p.controller_rate, "controller", p.controller_ping_ms, p.controller_traffic);
  for (const gateway of new Set([...(p.gateways || []), ...Object.keys(p.gateway_states || {})]))
    source(nameOf(gateway), "gateway", p.gateway_states?.[gateway] || "unknown", p.gateway_rates?.[gateway], gateway, p.gateway_ping_ms?.[gateway], p.gateway_traffic?.[gateway]);
  for (const item of existing.values()) item.remove();
  if (!node.childNodes.length) node.textContent = "Chưa xác nhận";
}
function peerName(ip) {
  const label = peers.find(p => p.wg_ip === ip)?.label;
  return label ? `${label} (${ip})` : ip;
}

// Views are addressable by hash so the browser Back button works.
const VIEWS = ["overview", "peers", "routes", "log"];
function showView() {
  const view = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "overview";
  for (const section of document.querySelectorAll("[data-view]")) section.hidden = section.dataset.view !== view;
  for (const link of document.querySelectorAll("nav a")) {
    if (link.pathname === "/controller/" && link.hash === "#" + view) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  }
}
window.addEventListener("hashchange", () => { showView(); scrollTo(0, 0); });
function goTo(view) { if (location.hash !== "#" + view) location.hash = view; showView(); }

// --- Things to handle, derived from /health by rules.js.
let hostOnly = new Set(), customRoutes = [], lastHealth = null;
const issueNodes = new Map();
async function loadCustomRoutes() {
  try {
    hostOnly = new Set((await api("/ui-config")).data.host_only_gateways);
    const rows = [];
    for (const g of peers.filter(p => p.active && ["gateway", "dual"].includes(p.role) && hostOnly.has(p.wg_ip))) {
      const {data} = await api(`/gateways/${g.wg_ip}/peers`);
      for (const p of data.peers) if (p.effective && p.allowed_ips !== p.peer + "/32")
        rows.push({gateway: g.wg_ip, peer: p.peer, allowed_ips: p.allowed_ips});
    }
    customRoutes = rows;
    renderIssues();
  } catch (e) { notice("Không kiểm tra được AllowedIPs của gateway: " + e.message, true); }
}
function setText(node, text) { if (node.textContent !== text) node.textContent = text; }
function createIssue() {
  const root = document.createElement("div"), body = document.createElement("div");
  const title = document.createElement("strong"), badge = document.createElement("span"), detail = document.createElement("p");
  const more = document.createElement("details"), summary = document.createElement("summary"), table = document.createElement("table");
  const button = document.createElement("button");
  summary.textContent = "Xem căn cứ"; more.className = "compactDetails"; more.append(summary, table);
  body.append(badge, title, detail, more); root.append(body, button);
  return {root, title, badge, detail, more, table, button};
}
function renderIssues() {
  if (!lastHealth) return;
  const issues = [...(blocked?.closed?.length ? [{id: "firewall", severity: "critical", title: `Tường lửa của VPS đang chặn ${blocked.closed.join(", ")}`, detail: "Agent và thiết bị ở ngoài chưa vào được. Chạy các lệnh trong “Xem căn cứ” trên VPS. Tường lửa của nhà cung cấp VPS cũng phải mở cùng các port này.", action: null, evidence: blocked.commands.map(c => ({label: "Lệnh", value: c, state: "old"}))}] : []), ...twins.map(ip => ({id: "twin-" + ip, severity: "warning", title: `Có thể hai máy đang dùng chung config của ${nameOf(ip)}`, detail: "Địa chỉ kết nối đổi qua đổi lại liên tục, hai máy giành kết nối của nhau nên mạng chập chờn. Tạo thêm một thiết bị và dùng QR riêng cho máy thứ hai.", action: null, evidence: [{label: "Thiết bị", value: ip, state: "old"}]})), ...diagnose(lastHealth, customRoutes, peerName)], panel = $("issues");
  // Update in place: the list refreshes every 2 s and must keep focus and open details.
  for (const [id, node] of issueNodes) if (!issues.some(i => i.id === id)) { node.root.remove(); issueNodes.delete(id); }
  issues.forEach((issue, index) => {
    if (!issueNodes.has(issue.id)) issueNodes.set(issue.id, createIssue());
    const node = issueNodes.get(issue.id);
    node.root.className = "issue " + issue.severity;
    setText(node.badge, {critical: "Cần xử lý", warning: "Nên kiểm tra", info: "Thông tin"}[issue.severity]);
    setText(node.title, issue.title); setText(node.detail, issue.detail);
    node.more.hidden = !issue.evidence.length;
    while (node.table.rows.length > issue.evidence.length) node.table.deleteRow(-1);
    issue.evidence.forEach((e, i) => {
      const row = node.table.rows[i] || node.table.insertRow();
      while (row.cells.length < 3) row.insertCell();
      setText(row.cells[0], e.label); setText(row.cells[1], e.value);
      setText(row.cells[2], {ok: "Tốt", old: "Cần xem", unknown: "Chưa rõ"}[e.state]); row.cells[2].className = "state-" + e.state;
    });
    node.button.hidden = !issue.action;
    if (issue.action) {
      setText(node.button, issue.action.label);
      node.button.onclick = () => run(() => showPeerDetail(issue.action.ip));
    }
    if (panel.children[index] !== node.root) panel.insertBefore(node.root, panel.children[index] || null);
  });
  const urgent = issues.filter(i => i.severity !== "info").length;
  setText($("issueSummary"), urgent ? `${urgent} việc cần xem` : "Chưa phát hiện vấn đề");
  $("issueSummary").className = "issueSummary " + (urgent ? "bad" : "good");
  setText($("navIssues"), urgent ? String(urgent) : "");
}

async function setGatewayRole(ip, role) {
  const {data, etag} = await api(`/gateway-admin/${ip}`);
  if (!etag) throw new Error("Thiếu phiên bản gateway");
  const removing = role === "client" && data.role !== "client";
  const clearing = role === "client" || data.role === "client";
  const warning = clearing ? `\nXóa ${data.outgoing_count} bản ghi quyền đi ra của IP này.` : "";
  if (!confirm(`${ip}: ${data.role} → ${role}${warning}\n${removing ? "Thiết bị vẫn được giữ. " : ""}Vai trò sẽ do web quản lý. Xác nhận?`)) return;
  await api(`/gateway-admin/${ip}`, "PATCH", {role}, etag);
  notice("Đã lưu vai trò gateway.");
  await refresh();
}
async function refreshGatewayAdmin() {
  const {data} = await api("/gateway-admin");
  const body = $("gatewayAdminRows"), candidate = $("gatewayCandidate");
  const selected = candidate.value;
  body.replaceChildren(); candidate.replaceChildren();
  for (const p of data.peers) {
    if (p.role === "client") {
      if (p.active) option(candidate, p.wg_ip, p.wg_ip);
      if (!p.outgoing_count) continue;
      const row = document.createElement("tr"); cell(row, p.wg_ip);
      cell(row, "Thiết bị · quyền cũ"); cell(row, p.active ? "Đang dùng" : "Không còn"); cell(row, p.outgoing_count);
      const actions = cell(row, "");
      const clean = document.createElement("button"); clean.textContent = "Xóa quyền gateway cũ";
      clean.onclick = () => run(() => setGatewayRole(p.wg_ip, "client"));
      actions.appendChild(clean); body.appendChild(row);
      continue;
    }
    const row = document.createElement("tr"); cell(row, p.wg_ip);
    const roleCell = cell(row, ""), role = document.createElement("select");
    option(role, "gateway", "Gateway"); option(role, "dual", "Dual"); role.value = p.role;
    roleCell.appendChild(role);
    cell(row, (p.active ? "Đang dùng" : "Không còn") + (p.managed ? " · Theo web" : " · Tự động"));
    cell(row, p.outgoing_count);
    const actions = cell(row, "");
    const save = document.createElement("button"); save.textContent = "Lưu vai trò";
    save.onclick = () => run(() => setGatewayRole(p.wg_ip, role.value));
    const remove = document.createElement("button"); remove.textContent = "Xóa gateway"; remove.className = "danger";
    remove.onclick = () => run(() => setGatewayRole(p.wg_ip, "client"));
    actions.append(save, remove); body.appendChild(row);
  }
  if ([...candidate.options].some(o => o.value === selected)) candidate.value = selected;
  $("promoteGateway").disabled = !data.enabled || !candidate.options.length;
  for (const control of body.querySelectorAll("button, select")) control.disabled = !data.enabled;
  $("gatewayAdminNotice").textContent = data.enabled ? "" : "Quản lý vai trò chưa được bật trên Controller.";
}
$("refreshGateways").onclick = () => run(refreshGatewayAdmin);
$("promoteGateway").onclick = () => run(async () => {
  if (!($("gatewayCandidate").value)) throw new Error("Chọn peer.");
  await setGatewayRole($("gatewayCandidate").value, $("gatewayRole").value);
});
// --- Peer window: details, label, gateway permissions and AllowedIPs with one Save button.
// It opens above the page, so the table never moves.
let detailRequest = 0;
let editor = null;  // {ip, fields..., rows} for the peer shown in the window
const sameRoutes = (a, b) => {
  const set = text => [...new Set(text.split(",").map(p => p.trim()).filter(Boolean))].sort().join();
  return set(a) === set(b);
};
function make(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function peerNotice(message, error = false) {
  $("peerDialogNotice").textContent = message;
  $("peerDialogNotice").style.color = error ? "#ff9c9c" : "#8dd9b5";
}
function pendingEdits() {
  if (!editor) return [];
  const edits = [];
  if (editor.fields.some(f => f.input.value !== f.initial)) edits.push("peer");
  for (const r of editor.rows) {
    if (r.box && r.box.checked !== r.initial) edits.push("permission");
    if ((!r.box || r.box.checked) && !sameRoutes(r.field.value, r.routes)) edits.push("routes");
  }
  return edits;
}
function updatePeerSave() {
  const count = pendingEdits().length;
  $("peerSave").disabled = !count || Boolean(editor?.saving);
  setText($("peerSave"), count ? `Lưu ${count} thay đổi` : "Lưu");
}
function closePeerDialog() {
  if (editor?.saving) return;
  if (pendingEdits().length && !confirm("Bỏ các thay đổi chưa lưu?")) return;
  $("peerDialog").close();
}
// Every page writes networks the same way: the address of the device first, then the rest in order.
const networks = (value, ip) => (Array.isArray(value) ? [...value] : String(value || "").split(",")).map(n => n.trim()).filter(Boolean).sort((a, b) => (a !== ip + "/32") - (b !== ip + "/32") || (a < b ? -1 : 1)).join(", ");
// What an agent uses for one device, beside what was saved here.
const APPLIED = {match: ["✓ khớp", "ok"], manual: ["đã có rule thủ công trên agent", "old"], waiting: ["đang chờ agent áp dụng", "old"], different: ["KHÁC cấu hình đã lưu", "bad"], absent: ["agent chưa thêm thiết bị này", "bad"], old: ["agent đang mất kết nối", "old"], problem: ["có lỗi", "bad"], unknown: ["agent chưa báo", ""]};
// Networks that were set on the machine of the agent itself.
function byHand(a) {
  return (a.manual || []).map(m => m.wanted === a.peer ? `${m.network}: đã có rule thủ công qua ${nameOf(m.peer)}, agent giữ rule đó${m.detail ? " (" + m.detail + ")" : ""}`
    : m.state === "same" ? `${m.network}: agent đã có sẵn rule thủ công giống vậy`
    : m.state === "other" ? `Route thủ công ${m.network}, giữ thay cho ${nameOf(m.wanted)}${m.detail ? " (" + m.detail + ")" : ""}`
    : m.state === "blocked" ? `Route thủ công ${m.network} chưa dùng được: ${m.detail}`
    : `Route thủ công ${m.network}${m.state === "waiting" ? " đang chờ áp dụng" : m.detail ? " (" + m.detail + ")" : ""}`);
}
function appliedText(a) {
  const [words] = APPLIED[a.state], using = a.using && a.present ? networks(a.using, a.peer) : "";
  if (a.state === "old") return `Lần cuối agent dùng: ${using || "không có"} · ${formatTime(a.seen_at)} · ${words}`;
  return [using && `Agent đang dùng: ${using}`, words, a.problem, ...byHand(a)].filter(Boolean).join(" · ");
}
function showReported(node, a) {
  setText(node, a ? appliedText(a) : "Gateway chưa báo AllowedIPs thực tế."); node.className = "reportedRoutes" + (a && APPLIED[a.state][1] ? " state-" + APPLIED[a.state][1] : "");
}
function permissionRow(link, name, canToggle, others) {
  const root = make("div", "permissionRow"), title = make(canToggle ? "label" : "strong", "permissionName");
  const row = {...link, initial: link.effective, routes: link.allowed_ips, box: null};
  if (canToggle) {
    row.box = make("input"); row.box.type = "checkbox"; row.box.checked = link.effective;
    title.append(row.box);
  }
  title.append(document.createTextNode(name));
  row.field = make("input"); row.field.value = networks(link.allowed_ips, link.peer);
  row.field.setAttribute("aria-label", `AllowedIPs ${link.gateway} → ${link.peer}`);
  row.field.title = "CIDR cách nhau bằng dấu phẩy; địa chỉ WireGuard /32 sẽ luôn được giữ";
  row.feedback = make("small", "routeFeedback"); row.feedback.setAttribute("role", "status");
  row.reported = make("small");
  row.check = () => checkAllowedIps(row.field.value, link.peer, others, hostOnly.has(link.gateway), peerName);
  const update = () => {
    const on = !row.box || row.box.checked, edited = !sameRoutes(row.field.value, row.routes);
    row.field.disabled = !on;
    const result = on ? row.check() : {level: "ok"};
    const permission = row.box && row.box.checked !== row.initial ? (on ? "Sẽ cấp quyền. " : "Sẽ thu hồi quyền.") : "";
    setText(row.feedback, permission + (on && (edited || result.level !== "ok") ? result.message : ""));
    row.feedback.style.color = {ok: permission && !on ? "#ffd18c" : "#8dd9b5", warning: "#ffd18c", error: "#ff9c9c"}[result.level];
    row.field.setAttribute("aria-invalid", String(result.level === "error"));
    row.reported.hidden = !row.initial;
    updatePeerSave();
  };
  row.field.oninput = update;
  if (row.box) row.box.onchange = update;
  row.update = update;
  showReported(row.reported, link.applied && {...link.applied, peer: link.peer});
  root.append(title, row.field, row.feedback, row.reported);
  row.root = root;
  return row;
}
async function loadPeerDialog(ip, message = "") {
  const request = ++detailRequest;
  const [{data: d}, {data: identity, etag}] = await Promise.all([api(`/peers/${ip}/detail`), api(`/peers/${ip}`)]);
  const isGateway = ["gateway", "dual"].includes(d.peer.role);
  const active = Boolean(d.registry?.active), pending = d.peer.role === "pending";
  let links = [];
  // A gateway is also a device on the other gateways: its own networks are set there.
  const own = isGateway ? d.links.filter(l => l.effective && l.peer === ip) : [];
  if (isGateway) links = [...own, ...d.links.filter(l => l.effective && l.gateway === ip)];
  else if (active && d.peer.role === "client") {
    links = peers.filter(p => p.active && ["gateway", "dual"].includes(p.role)).map(g =>
      d.links.find(l => l.gateway === g.wg_ip && l.peer === ip) ||
      {gateway: g.wg_ip, peer: ip, effective: false, allowed_ips: ip + "/32", reported: null});
  }
  // Permissions already on each gateway, to spot overlaps while typing.
  const onGateway = new Map();
  await Promise.all([...new Set(links.map(l => l.gateway))].map(async gateway => {
    try { onGateway.set(gateway, (await api(`/gateways/${gateway}/peers`)).data.peers.filter(p => p.effective)); }
    catch { onGateway.set(gateway, []); }  // The server still rejects overlaps on save.
  }));
  if (request !== detailRequest || !$("peerDialog").open) return;

  setText($("peerDialogTitle"), d.peer.label ? `${d.peer.label} · ${d.peer.wg_ip}` : d.peer.wg_ip);
  const body = $("peerDialogBody"), top = body.scrollTop;
  body.replaceChildren();
  editor = {ip, etag, pending, fields: [], rows: [], saving: false};
  if (active || pending) {
    const form = make("div", "peerFields");
    const add = (key, title, value, max) => {
      const label = make("label", "", title), input = make("input");
      input.value = value; if (max) input.maxLength = max;
      input.oninput = updatePeerSave; label.append(input); form.append(label);
      editor.fields.push({key, input, initial: value});
    };
    if (pending) { add("wg_ip", "IP", identity.wg_ip); add("public_key", "Public key", d.peer.public_key); }
    add("label", "Nhãn", identity.label || "", 80);
    body.append(form);
  }
  if (!pending) {
    if (own.length) body.append(make("h3", "", "AllowedIPs của máy này"), make("p", "muted", "Dải mạng nằm sau máy này, đặt riêng cho từng gateway khác. Ví dụ để NAS vào được mạng LAN của máy này, thêm dải LAN vào dòng của NAS đó."));
    for (const link of own) { const row = permissionRow(link, "Trên " + peerName(link.gateway), false, onGateway.get(link.gateway)); editor.rows.push(row); body.append(row.root); row.update(); }
    links = links.slice(own.length);
    body.append(make("h3", "", isGateway ? `Thiết bị đi qua máy này (${links.length})` : "Quyền gateway và AllowedIPs"));
    if (isGateway && links.length) body.append(make("p", "muted", "Mỗi ô là dải của thiết bị đó, không phải của máy này."));
    if (!links.length) body.append(make("p", "muted", isGateway ? "Chưa có thiết bị nào được cấp quyền."
      : active ? "Chưa có gateway nào đang hoạt động." : "Chỉ chỉnh quyền cho thiết bị đang dùng."));
    else if (!isGateway) body.append(make("p", "muted", "Đánh dấu gateway mà thiết bị được dùng. Ô bên cạnh là dải mạng nằm SAU thiết bị, thường để nguyên IP /32. Dải mà thiết bị đi tới qua VPN (như 0.0.0.0/0, 1.1.1.1/32) đặt ở nút Sửa của thiết bị."));
    for (const link of links) {
      const row = permissionRow(link, peerName(isGateway ? link.peer : link.gateway), !isGateway, onGateway.get(link.gateway));
      editor.rows.push(row); body.append(row.root); row.update();
    }
  }
  body.append(make("h3", "", "Thông tin"));
  const grid = make("div", "detailGrid"); body.append(grid);
  const item = (title, value) => {
    const box = make("div", "detailItem"); box.append(make("small", "", title), document.createTextNode(value)); grid.append(box);
  };
  const date = ts => ts ? formatTime(ts) : "Chưa có";
  item("IP VPN", d.peer.wg_ip); item("Loại", {client: "Thiết bị", gateway: "Gateway", dual: "Gateway và thiết bị", pending: "Bản ghi chờ"}[d.peer.role] || d.peer.role);
  item("Bản ghi", d.registry ? (d.registry.active ? "Đang dùng" : "Không còn") : "Chưa có");
  item("Ghi nhận", date(d.registry?.last_seen)); item("Bắt tay với VPS", date(d.runtime?.handshake));
  item("Gửi danh sách", date(d.export?.last_export_ok)); item("Agent xác nhận", date(d.ack_at));
  item("VPS đọc WireGuard", date(d.runtime_updated_at)); item("Controller cập nhật", date(d.controller_updated_at));
  if (isGateway) {
    const filter = make("button", "", "Lọc bảng theo gateway này"); filter.type = "button";
    filter.onclick = () => {
      closePeerDialog();
      if ($("peerDialog").open) return;
      goTo("peers"); $("filterGateway").value = ip; applyPeerFilters();
    };
    body.append(filter);
  }
  body.scrollTop = top;
  peerNotice(message);
  updatePeerSave();
}
async function showPeerDetail(ip) {
  const dialog = $("peerDialog");
  editor = null; updatePeerSave(); peerNotice("");
  setText($("peerDialogTitle"), peerName(ip));
  $("peerDialogBody").textContent = "Đang tải…";
  if (!dialog.open) dialog.showModal();
  try { await loadPeerDialog(ip); }
  catch (e) { $("peerDialogBody").textContent = "Không tải được: " + e.message; }
}
async function savePeer() {
  const current = editor;
  if (!current || current.saving) return;
  const enabled = current.rows.filter(r => !r.box || r.box.checked);
  const routes = enabled.filter(r => !sameRoutes(r.field.value, r.routes));
  const bad = enabled.find(r => (routes.includes(r) || !r.initial) && r.check().level === "error");
  if (bad) { bad.field.focus(); peerNotice("Sửa AllowedIPs chưa hợp lệ trước khi lưu.", true); return; }
  const grants = current.rows.filter(r => r.box && r.box.checked && !r.initial);
  const revokes = current.rows.filter(r => r.box && !r.box.checked && r.initial);
  const questions = revokes.map(r => `Thu hồi quyền trên ${peerName(r.gateway)}. Thiết bị sẽ mất đường đi qua gateway này.`);
  for (const r of enabled) if ((routes.includes(r) || !r.initial) && r.check().level === "warning")
    questions.push(`${peerName(r.gateway)}: ${r.check().message}`);
  if (questions.length && !confirm(questions.join("\n\n") + "\n\nVẫn lưu?")) return;

  const steps = [], changed = current.fields.filter(f => f.input.value !== f.initial);
  const value = key => current.fields.find(f => f.key === key).input.value;
  const stale = "Quyền đã thay đổi ở nơi khác. Đóng cửa sổ rồi mở lại để xem giá trị mới.";
  let ip = current.ip;
  if (changed.some(f => f.key !== "label")) steps.push(async () => {
    const next = value("wg_ip").trim();
    await api(`/peers/${ip}/pending`, "PATCH", {wg_ip: next, public_key: value("public_key").trim(), label: value("label")}, current.etag);
    ip = next;
  });
  else if (changed.length) steps.push(() => api(`/peers/${ip}`, "PATCH", {label: value("label")}, current.etag));
  if (grants.length === 1 && revokes.length === 1) steps.push(async () => {
    const path = `/${revokes[0].gateway}/${grants[0].gateway}/${ip}`;
    const {data, etag} = await api("/switch-preview" + path);
    if (!etag || !data.before.source.effective || data.before.destination.effective) throw new Error(stale);
    await api("/switch" + path, "POST", undefined, etag);
  });
  const permission = (r, grant) => async () => {
    const {data, etag} = await api(`/preview/${grant ? "grant" : "revoke"}/${r.gateway}/${r.peer}`);
    if (!etag || data.before.effective !== r.initial) throw new Error(stale);
    await api(`/links/${r.gateway}/${r.peer}`, grant ? "PUT" : "DELETE", undefined, etag);
  };
  const switching = grants.length === 1 && revokes.length === 1;
  if (!switching) steps.push(...grants.map(r => permission(r, true)));
  for (const r of enabled.filter(r => routes.includes(r) || !r.initial)) steps.push(async () => {
    const {data, etag} = await api(`/links/${r.gateway}/${r.peer}`);
    if (sameRoutes(data.allowed_ips, r.check().routes)) return;
    if (r.initial && !sameRoutes(data.allowed_ips, r.routes)) throw new Error(stale);
    await api(`/links/${r.gateway}/${r.peer}`, "PUT", {allowed_ips: r.field.value}, etag);
  });
  // Revoke last to reduce the risk of losing access during a change.
  if (!switching) steps.push(...revokes.map(r => permission(r, false)));

  current.saving = true; updatePeerSave(); peerNotice("Đang lưu…");
  let done = 0, failure = null;
  try { for (const step of steps) { await step(); done++; } }
  catch (e) { failure = e; }
  if (done) try { await refresh(); } catch (e) { failure = failure || new Error("Đã lưu nhưng chưa làm mới được trang: " + e.message); }
  current.saving = false; updatePeerSave();
  if (failure) {
    const partial = done && done < steps.length;
    // Reload after a partial save, so the window shows what is really stored.
    if (partial) try { await loadPeerDialog(ip); } catch { /* keep the message below */ }
    peerNotice(partial ? `Chỉ lưu được một phần. ${failure.message} Kiểm tra lại các giá trị bên trên.` : failure.message, true);
    return;
  }
  const message = current.pending || current.rows.every(r => !routes.includes(r) && r.box?.checked === r.initial || !r.box && !routes.includes(r))
    ? "Đã lưu." : "Đã lưu. Gateway sẽ áp dụng ở lần đồng bộ tiếp theo.";
  try { await loadPeerDialog(ip, message); if (routes.length) followSaved(routes.map(r => r.gateway + " " + r.peer)); } catch (e) { peerNotice(message + " Chưa tải lại được: " + e.message, true); }
}
// While the window is open, refresh only what gateways report. Edits stay untouched.
async function refreshReported() {
  const current = editor;
  if (!current || current.saving || !$("peerDialog").open || !current.rows.length) return [];
  try {
    const {data} = await api(`/peers/${current.ip}/detail`);
    if (editor !== current) return [];
    for (const r of current.rows)
      { const found = data.links.find(l => l.gateway === r.gateway && l.peer === r.peer)?.applied; showReported(r.reported, found && {...found, peer: r.peer}); }
    return data.links;
  } catch { /* The next refresh tries again. */ }
  return [];
}
// After a save: say what became of it as soon as the gateways have answered.
async function followSaved(keys) {
  const current = editor;
  for (let i = 0; i < 15; i++) {
    await new Promise(done => setTimeout(done, 1000));
    const links = await refreshReported();
    if (editor !== current || !current) return;
    const found = links.filter(l => keys.includes(l.gateway + " " + l.peer) && l.applied);
    if (!found.length || found.some(l => l.applied.state === "waiting")) continue;
    const text = found.map(l => { const {state, problem} = l.applied, hand = byHand({...l.applied, peer: l.peer}); return `${nameOf(l.gateway)}: ${state === "match" ? "đã áp dụng" : state === "manual" ? "đã có rule thủ công" : problem || APPLIED[state][0]}${hand.length ? " · " + hand.join(" · ") : ""}`; });
    peerNotice(text.join(" | "), found.some(l => !["match", "manual"].includes(l.applied.state)));
    return;
  }
}
$("peerSave").onclick = () => run(savePeer);
$("peerClose").onclick = closePeerDialog;
$("peerDialog").addEventListener("cancel", event => { event.preventDefault(); closePeerDialog(); });
$("peerDialog").addEventListener("close", () => { ++detailRequest; editor = null; });
$("peerDialog").addEventListener("mousedown", event => { if (event.target === $("peerDialog")) closePeerDialog(); });
$("peerDialogBody").addEventListener("keydown", event => {
  if (event.key === "Enter" && event.target.tagName === "INPUT" && event.target.type !== "checkbox" && !$("peerSave").disabled) {
    event.preventDefault(); $("peerSave").click();
  }
});
setInterval(() => { if (!document.hidden) refreshReported(); }, 5000);
let syncRefreshPending = false;
async function refreshHealth() {
  const panel = $("healthSummary");
  try {
    const data = (await api("/health")).data;
    document.body.classList.toggle("solo", !data.gateways.length);  // Without a NAS its columns and cards say nothing.
    presence = data.peer_presence || {};
    lastHealth = data; renderIssues();
    applyPeerFilters();
    const totalGateways = data.gateways.length;
    const direct = data.controller_online_clients;
    $("controllerClientsTitle").textContent = `Thiết bị đã kết nối tới VPS: ${direct == null ? "chưa xác nhận" : direct.length}`;
    const directList = $("controllerClients"); directList.replaceChildren();
    for (const ip of direct || []) {
      const row = document.createElement("div");
      row.textContent = peers.find(p => p.wg_ip === ip)?.label ? `${ip} · ${peers.find(p => p.wg_ip === ip).label}` : ip;
      directList.appendChild(row);
    }
    if (direct && !direct.length) directList.textContent = "Chưa thấy hoạt động gần đây.";
    const age = seconds => seconds == null ? "Chưa có" : seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)} phút`;
    const opened = new Set([...panel.querySelectorAll("details[open][data-gateway]")].map(d => d.dataset.gateway));
    const openClients = new Set([...panel.querySelectorAll("details[open][data-online-gateway]")].map(d => d.dataset.onlineGateway));
    if (!getSelection().isCollapsed && panel.contains(getSelection().anchorNode)) return;  // An address is being copied.
    panel.replaceChildren();
    const cards = document.createElement("div"); cards.className = "gatewayCards";
    const other = document.createElement("details"); other.className = "compactDetails";
    const summary = document.createElement("summary"); other.appendChild(summary);
    let unconfirmed = 0, onlineCount = 0;
    const fresh = n => n != null && n <= 120;
    for (const g of data.gateways) {
      const online = (g.peer_report_age_seconds != null && g.peer_report_age_seconds <= 10)
        || (fresh(data.controller_snapshot_age_seconds) && g.export_age_seconds != null && g.export_age_seconds <= 60)
        || (fresh(data.runtime_age_seconds) && g.ack_age_seconds != null && g.ack_age_seconds <= 90);
      const card = document.createElement("div"); card.className = "gatewayCard";
      card.dataset.gateway = g.wg_ip;
      const title = document.createElement("div"); title.className = "gatewayTitle";
      const name = document.createElement("span"); name.textContent = nameOf(g.wg_ip);
      const badge = document.createElement("span"); badge.className = online ? "online" : "gatewayMeta";
      badge.textContent = online ? "● Đã kết nối" : "Chưa xác nhận"; title.append(name, badge);
      const meta = document.createElement("div"); meta.className = "gatewayMeta";
      const clients = g.online_client_count == null ? "Thiết bị đã kết nối: chưa rõ" : `Thiết bị đã kết nối: ${g.online_client_count}`;
      const agent = agentOf(g.wg_ip); meta.textContent = [g.wg_ip, agent.machine && "máy " + agent.machine, agent.version ? "bản " + agent.version : "chưa rõ phiên bản"].filter(Boolean).join(" · ");
      const clientList = document.createElement("details"); clientList.className = "onlineList";
      clientList.dataset.onlineGateway = g.wg_ip; clientList.open = openClients.has(g.wg_ip);
      const clientSummary = document.createElement("summary"); clientSummary.textContent = clients; clientList.appendChild(clientSummary);
      for (const ip of g.online_clients || []) {
        const row = document.createElement("div");
        const label = peers.find(p => p.wg_ip === ip)?.label;
        row.textContent = label ? `${ip} · ${label}` : ip; clientList.appendChild(row);
      }
      if (g.online_client_count === 0) {
        const row = document.createElement("div"); row.textContent = "Không có thiết bị nào đang kết nối."; clientList.appendChild(row);
      }
      const detail = document.createElement("details"); detail.className = "compactDetails";
      detail.dataset.gateway = g.wg_ip; detail.open = opened.has(g.wg_ip);
      const s = document.createElement("summary"); s.textContent = "Tín hiệu"; detail.appendChild(s);
      const signals = document.createElement("div"); signals.textContent = `Gửi danh sách ${age(g.export_age_seconds)} · Xác nhận ${age(g.ack_age_seconds)} · Bắt tay ${age(g.handshake_age_seconds)} · Lỗi gửi ${g.export_error_streak ?? "—"}`;
      const at = addressOf(g.wg_ip), address = make("div", "gatewayAddress"); address.append(make("span", "", at.title + ": "), make("b", "", at.text), make("span", "", at.note && " · " + at.note));
      address.title = "Địa chỉ mà WireGuard trên VPS đang thấy.";
      detail.appendChild(signals); card.append(title, meta, address, clientList, detail);
      const report = document.createElement("div");
      report.textContent = `Báo cáo: ${age(g.peer_report_age_seconds)}`;
      detail.appendChild(report);
      if (online) { cards.appendChild(card); onlineCount++; }
      else { other.appendChild(card); unconfirmed++; }
    }
    if (!onlineCount) { const empty = document.createElement("p"); empty.textContent = "Chưa xác nhận gateway online."; panel.appendChild(empty); }
    else panel.appendChild(cards);
    if (unconfirmed) { summary.textContent = `${unconfirmed} gateway chưa xác nhận`; panel.appendChild(other); }
    $("gatewayCount").textContent = `${onlineCount}/${totalGateways}`;
    const source = document.createElement("div"); source.className = "gatewayMeta";
    source.textContent = `VPS đọc WireGuard: ${age(data.runtime_age_seconds)} · Controller: ${age(data.controller_snapshot_age_seconds)}`;
    panel.appendChild(source);
  } catch (e) { panel.textContent = "Không tải được sức khỏe: " + e.message; }
}
async function refreshOverview() {
  const overview = (await api("/overview")).data;
  $("authorizedPeers").textContent = String(overview.authorized_peers ?? "—");
  $("databaseState").textContent = overview.database === "ok" ? "Hoạt động" : "Chưa xác nhận";
}
const older = (a, b) => parseInt(a, 10) < parseInt(b, 10);
async function refreshVersions() {
  try {
    const data = (await api("/agent-connections")).data;
    $("appVersion").textContent = "bản " + data.controller_version;
    const behind = data.agents.filter(a => a.agent_version && older(a.agent_version, data.controller_version)).length;
    $("controllerVersion").textContent = data.controller_version + (behind ? ` · ${behind} agent cũ hơn` : "");
  } catch { /* The next refresh tries again. */ }
}
async function refreshSyncStatus(health = true) {
  if (syncRefreshPending) return;
  syncRefreshPending = true;
  try {
    const [answer] = await Promise.all([api("/sync-status"), loadCustomRoutes(), health && refreshHealth(), refreshOverview(), refreshVersions()]);
    const sync = answer.data;
    $("serverState").textContent = !sync.available ? "Chưa có trạng thái" : sync.stale ? "Dữ liệu đã cũ" : "Đang cập nhật";
    $("serverState").style.color = sync.available && !sync.stale ? "#8dd9b5" : "#ffd18c";
  } catch {
    $("serverState").textContent = "Chưa xác nhận";
  } finally {
    syncRefreshPending = false;
  }
}
// --- Live counters of the interface. "Down" and "up" are from the device's side.
let known = null, flowing = {}, reached = {}, flowLine = null, blocked = null;  // Flowing: public key -> [received, sent, per second, per second] on this VPS. Reached: gateway -> device -> the same, as that gateway counted. Blocked: ports that the firewall of this VPS drops.
const size = n => { const units = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return `${i && n < 100 ? n.toFixed(1) : Math.round(n)} ${units[i]}`; };
async function refreshTraffic() {
  try { known = await vps("wireguard"); } catch { return; }
  blocked = known.blocked; drawTraffic(); listen();
}
const flowOpen = new Set();  // Devices whose table of all ways is open.
const put = (node, text) => { if (node.textContent !== text) node.textContent = text; };
const amounts = r => r ? [`↓ ${size(r.down)}`, `↑ ${size(r.up)}`] : ["—", ""], paces = r => r ? [`↓ ${size(r.downSpeed)}/s`, `↑ ${size(r.upSpeed)}/s`] : ["—", ""];
function pair(node, words) {  // Two numbers with a place of their own, so that nothing moves when they change.
  if (node.children.length !== 2) node.replaceChildren(make("span", "flowNumber"), make("span", "flowNumber"));
  words.forEach((w, k) => put(node.children[k], w));
}
function drawWays(table, ways, main) {  // One row for the VPS and for each gateway. Rows are made again only when the ways change.
  const key = JSON.stringify(ways.map(w => [w.name, !!main && w.gateway === main]));
  if (table.dataset.ways !== key) {
    table.dataset.ways = key; const head = make("tr"); head.append(make("th", "", "Đi qua"), make("th", "", "Tốc độ"), make("th", "", "Đã tải"));
    table.replaceChildren(head, ...ways.map(w => { const row = make("tr"), who = make("td", "", w.name); if (main && w.gateway === main) who.append(make("small", "", "ra Internet")); row.append(who, make("td"), make("td")); return row; }));
  }
  ways.forEach((w, k) => { const [, speed, total] = table.rows[k + 1].cells; pair(speed, paces(w)); pair(total, amounts(w)); });
}
function drawTraffic() {
  const w = known; if (!w) return;
  const rows = new Map([...$("peerRows").querySelectorAll("tr[data-key]")].map(r => [r.dataset.key, r])), count = Object.keys(w.peers).length, none = () => ({down: 0, up: 0, downSpeed: 0, upSpeed: 0});
  const add = (sum, r) => { for (const k of ["down", "up", "downSpeed", "upSpeed"]) sum[k] += r[k]; }, told = new Map(), total = none(); let online = 0;
  for (const [gateway, devices] of Object.entries(reached)) {
    for (const [ip, [received, sent, up, down]] of Object.entries(devices)) {
      if (ip === w.address) continue;  // The tunnel to this VPS.
      told.set(ip, [...(told.get(ip) || []), {name: nameOf(gateway), gateway, down: sent, up: received, downSpeed: down || 0, upSpeed: up || 0}]);
    }
  }
  const machines = new Map(peers.map(p => [p.public_key, p]));
  for (const [key, p] of Object.entries(w.peers)) {
    const [received, sent, up, down] = flowing[key] || [p.received, p.sent, 0, 0], own = {name: "VPS", gateway: "", down: sent, up: received, downSpeed: down || 0, upSpeed: up || 0};
    const age = p.handshake ? Math.max(0, w.now - p.handshake) : null, others = told.get(machines.get(key)?.wg_ip) || []; add(total, own); online += age != null && age <= 180;
    // The gateway for the Internet as it was chosen; for a device that was made elsewhere the one that it used most.
    const gateway = ["gateway", "dual"].includes(machines.get(key)?.role), wanted = through.get(key)?.gateway || "";  // A gateway goes out by itself.
    const chosen = gateway ? "" : wanted || others.reduce((best, r) => r.down + r.up > (best ? best.down + best.up : 0) ? r : best, null)?.gateway || "", main = chosen ? others.find(r => r.gateway === chosen) : own;
    const cell = rows.get(key)?.querySelector(".usage"); if (!cell) continue;
    if (!cell.querySelector(".flowMore")) {
      const more = make("button", "flowMore"); more.type = "button"; more.onclick = () => { flowOpen.has(key) ? flowOpen.delete(key) : flowOpen.add(key); drawTraffic(); };
      cell.replaceChildren(make("div", "flowSpeed"), make("div", "flowTotal"), more, make("table", "flowWays"), make("small", "flowSeen"));
    }
    const [speed, sum, more, table, seen] = cell.children, open = flowOpen.has(key); pair(speed, paces(main)); pair(sum, amounts(main)); put(more, open ? "Thu gọn" : "Xem thêm"); more.setAttribute("aria-expanded", open);
    table.hidden = seen.hidden = !open; if (open) { drawWays(table, [...others].sort((a, b) => (b.gateway === chosen) - (a.gateway === chosen) || a.name.localeCompare(b.name)).concat(own), wanted && chosen); put(seen, age == null ? "Chưa bắt tay với VPS lần nào" : "Bắt tay với VPS " + formatAge(age)); }
    cell.title = chosen ? "Lưu lượng qua " + nameOf(chosen) : "Lưu lượng qua VPS";
  }
  for (const [key, row] of rows) if (!w.peers[key]) row.querySelector(".usage").textContent = "—";
  $("wgState").textContent = `· ${w.interface} · ${w.running ? "đang chạy" : "đang tắt"}`; $("wgState").style.color = w.running ? "#8dd9b5" : "#ff9c9c";
  put($("wgOnline"), `${online}/${count}`); pair($("wgSpeed"), paces(total)); pair($("wgTotal"), amounts(total)); put($("wgEndpoint"), `${w.host}:${w.udp_port || "?"}`); $("wgFirst").hidden = count > 0;
}
function flowed(now, before) {  // A new line has no speed for a moment. The last one stays meanwhile.
  for (const [key, row] of Object.entries(now)) if (row[2] === null && before[key]) row.splice(2, 2, ...before[key].slice(2));
  return now;
}
function listen() {  // Only while someone looks. The Controller sends new numbers every second.
  if (document.hidden) { flowLine?.close(); flowLine = null; return; }
  if (flowLine && flowLine.readyState !== 2) return;
  flowLine = new EventSource("/controller/api/flow"); flowLine.onmessage = e => { const now = JSON.parse(e.data); flowing = flowed(now.vps, flowing); reached = Object.fromEntries(Object.entries(now.gateways).map(([g, d]) => [g, flowed(d, reached[g] || {})])); drawTraffic(); };
}
document.addEventListener("visibilitychange", listen);
setInterval(() => { if (!document.hidden) refreshTraffic(); }, 3000);
let shares = new Map();  // Public key -> the link that works now.
function showShare(p) {
  const body = $("configBody"), now = shares.get(p.public_key), hours = document.createElement("select"), once = document.createElement("input"), label = make("label", "shareOnce"), go = make("button", "primary", now ? "Tạo link mới" : "Tạo link"), out = make("div");
  $("configTitle").textContent = `Chia sẻ ${p.label || p.wg_ip}`; option(hours, "1", "1 giờ"); option(hours, "24", "24 giờ"); option(hours, "168", "7 ngày"); hours.value = "24"; hours.setAttribute("aria-label", "Thời hạn");
  once.type = "checkbox"; once.checked = true; label.append(once, document.createTextNode("Chỉ mở được một lần"));
  const row = make("div", "row"); row.append(make("span", "", "Hết hạn sau"), hours, label, make("span", "grow"), go);
  const nodes = [make("p", "", "Người có link xem được QR và tải config mà không cần đăng nhập. Chỉ gửi cho đúng người dùng thiết bị này.")];
  if (now) {
    const old = make("div", "row"), stop = make("button", "danger", "Thu hồi link"); old.append(make("span", "", `Đang có một link${now.once ? " dùng một lần" : ""}, hết hạn ${formatTime(now.expires)}. Tạo link mới sẽ thay link này.`), stop);
    stop.onclick = () => run(async () => { await vps("share-peer", {wg_ip: p.wg_ip, public_key: p.public_key, revoke: true}); shares.delete(p.public_key); showShare(p); notice("Đã thu hồi link."); }); nodes.push(old);
  }
  go.onclick = () => run(async () => {
    const r = await vps("share-peer", {wg_ip: p.wg_ip, public_key: p.public_key, hours: Number(hours.value), once: once.checked}), link = (r.base || location.origin) + r.path; shares.set(p.public_key, {expires: r.expires, once: once.checked});
    const field = document.createElement("input"), copy = make("button", "primary", "Sao chép link"), line = make("div", "row"); field.value = link; field.readOnly = true; field.setAttribute("aria-label", "Link chia sẻ"); field.onfocus = () => field.select(); line.append(field, copy);
    copy.onclick = async () => { try { await navigator.clipboard.writeText(link); copy.textContent = "Đã chép"; } catch { field.focus(); copy.textContent = "Nhấn Ctrl+C"; } setTimeout(() => copy.textContent = "Sao chép link", 1800); };
    out.replaceChildren(make("h3", "", "Link chia sẻ"), line, make("p", "muted", `Hết hạn ${formatTime(r.expires)}. Link chỉ hiện lần này; mất thì tạo link mới.`));
    if (!r.base) out.append(make("p", "shareWarn", "Web này đang chỉ mở trong VPS nên người khác chưa mở được link. Hãy dùng tên miền Cloudflare Tunnel, hoặc bật mở web từ Internet trong mục Cài đặt, rồi tạo link lại."));
  });
  body.replaceChildren(...nodes, row, out); if (!$("configDialog").open) $("configDialog").showModal();
}
let locked = new Map();  // Devices made here: public key -> temporarily locked.
let limits = new Map();  // Public key -> the end of its last day.
let through = new Map();  // Public key -> {gateway, through} in the configuration of the device.
let remotes = {};  // Public key -> port of Remote Desktop, where the user of that computer allows it.
let twins = [];  // Addresses whose configuration seems to be used by two computers.
let opened = new Set(), managed = new Set(), gone = [], versions = new Map();  // Managed: a computer that keeps its own configuration. Versions: client-only machines' reported agent version.
async function vps(path, body) {
  const r = await fetch("/controller/api/" + path, body ? {method: "POST", headers: {"X-Setup": "1", "Content-Type": "application/json"}, body: JSON.stringify(body)} : {});
  let data; try { data = await r.json(); } catch { throw new Error(`Phản hồi không hợp lệ (${r.status})`); }
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error(`Phản hồi không hợp lệ (${r.status})`);
  if (!r.ok) throw new Error(data.error || "Lỗi " + r.status); return data;
}
async function changeAddress(p) {
  const gateway = ["gateway", "dual"].includes(p.role), name = p.label || p.wg_ip;
  const after = gateway ? "Agent trên máy đó tự đổi. Không liên lạc được qua IP mới thì sau 2 phút tự quay về IP cũ." : managed.has(p.public_key) ? "Máy này tự đổi theo sau vài giây." : opened.has(p.public_key) ? "Thiết bị mất kết nối cho tới khi quét lại QR hoặc tải lại config."
    : "Config của thiết bị này không lưu trên VPS: đổi xong, bạn phải tự sửa dòng Address trên thiết bị. Chưa sửa thì thiết bị mất kết nối.";
  const next = prompt(`IP mới trong VPN cho ${name} (đang là ${p.wg_ip})\n\nQuyền và tên được giữ. ${after}`, p.wg_ip);
  if (next === null || next.trim() === p.wg_ip) return;
  const a = await vps("change-address", {wg_ip: p.wg_ip, public_key: p.public_key, new_ip: next.trim()});
  if (a.gateway) { notice(`Đã gửi yêu cầu đổi IP của ${name} sang ${a.wg_ip}. Xem kết quả ở mục Gateway.`); return; }
  await refresh(); notice(`Đã đổi IP của ${name} sang ${a.wg_ip}. ` + (a.managed ? "Máy đó tự đổi theo sau vài giây." : a.config ? "Quét lại QR hoặc tải lại config trên thiết bị." : `Trên thiết bị, sửa dòng Address thành ${a.wg_ip}/32.`));
  if (a.config && !a.managed) await showConfig({...p, wg_ip: a.wg_ip});
}
async function showConfig(p) {
  const c = await vps("peer-config", {wg_ip: p.wg_ip, public_key: p.public_key});
  $("configTitle").textContent = `${c.label || "Thiết bị"} · ${c.wg_ip}`; showPeerConfig($("configBody"), c, "Config theo địa chỉ hiện tại của VPS và NAS.", body => vps("peer-config", body)); $("configDialog").showModal();
}
$("configClose").onclick = () => $("configDialog").close();
$("configDialog").onclose = () => { if (!$("configDialog").open) $("configBody").replaceChildren(); };  // Not when it was opened again meanwhile.
$("cleanPeers").onclick = () => run(async () => {
  if (!confirm(`Xóa hẳn bản ghi và quyền của ${gone.length} thiết bị không còn trên WireGuard?\n\n${gone.join(", ")}`)) return;
  const {deleted} = await vps("clean-peers", {wg_ips: gone}); await refresh(); notice(`Đã dọn ${deleted.length} thiết bị.`);
});
async function refresh() {
  await together();
  const [list, issued] = await Promise.allSettled([api("/peers"), vps("issued")]);
  if (list.status === "rejected") throw list.reason;
  peers = list.value.data.peers;
  try {
    if (issued.status === "rejected") throw issued.reason;
    const own = issued.value; opened = new Set(own.peers.filter(p => p.config).map(p => p.public_key)); managed = new Set(own.peers.filter(p => p.managed).map(p => p.public_key)); versions = new Map(own.peers.filter(p => p.agent_version).map(p => [p.public_key, p.agent_version])); through = new Map(own.peers.filter(p => p.through?.length).map(p => [p.public_key, p])); gone = own.gone; remotes = own.rdp || {}; twins = own.twins || []; limits = new Map(own.peers.filter(p => p.until).map(p => [p.public_key, p.until])); shares = new Map(own.peers.filter(p => p.share).map(p => [p.public_key, p.share])); locked = new Map(own.peers.filter(p => p.kind === "client").map(p => [p.public_key, p.paused]));
  } catch { opened = new Set(); gone = []; locked = new Map(); }
  $("cleanPeers").hidden = !gone.length; $("cleanPeers").textContent = `Dọn ${gone.length} thiết bị đã xóa`;
  await refreshHealth();
  const filterGateway = $("filterGateway"), previousFilter = filterGateway.value;
  filterGateway.replaceChildren(); option(filterGateway, "", "Mọi NAS");
  for (const p of peers.filter(p => p.active && ["gateway", "dual"].includes(p.role)))
    option(filterGateway, p.wg_ip, p.label ? `${p.label} · ${p.wg_ip}` : nameOf(p.wg_ip));
  const asked = sessionStorage.getItem("nas");  // From the NAS page.
  sessionStorage.removeItem("nas");
  if ([...filterGateway.options].some(o => o.value === (asked || previousFilter))) filterGateway.value = asked || previousFilter;
  $("peerRows").replaceChildren();
  for (const p of peers) {
    const row = document.createElement("tr");
    row.dataset.peer = p.wg_ip; row.dataset.key = p.public_key; row.classList.toggle("paused", Boolean(locked.get(p.public_key)));
    row.dataset.search = `${p.label || ""} ${p.wg_ip}`.toLowerCase();
    const kinds = {client: "Thiết bị", gateway: "Gateway", dual: "Gateway và thiết bị", pending: "Bản ghi chờ"};
    const who = cell(row, ""); who.append(make("b", "", p.label || (["gateway", "dual"].includes(p.role) ? (agentOf(p.wg_ip).machine || "Gateway") + " chưa đặt tên" : "Chưa đặt tên")), make("small", "", `${p.wg_ip} · ${["gateway", "dual"].includes(p.role) && agentOf(p.wg_ip).machine ? `${agentOf(p.wg_ip).machine} · bản ${agentOf(p.wg_ip).version}` : managed.has(p.public_key) ? `${spell(versions.get(p.public_key)).machine || "Windows"}, chỉ làm client${versions.get(p.public_key) ? " · bản " + spell(versions.get(p.public_key)).version : ""} · tự cập nhật` : p.role === "client" ? "đang dùng wg gốc" : kinds[p.role] || p.role}${locked.get(p.public_key) ? " · đang tạm khóa" : p.active || p.role === "pending" ? "" : " · không còn trên WireGuard"}`));
    who.append(make("small", "peerEndpoint", "Chưa có IP public"));
    if (p.agent_version?.endsWith("-win")) {
      const beta = p.update_channel === "beta", toggle = make("button", "", beta ? "Tắt nhận beta" : "Nhận bản beta");
      toggle.onclick = () => (!beta ? confirm("Bật kênh beta cho máy Windows này?") : true) && run(async () => { await vps("update-channel", {wg_ip: p.wg_ip, channel: beta ? "stable" : "beta"}); await refresh(); notice(beta ? "Đã tắt kênh beta." : "Đã bật kênh beta."); });
      who.append(make("small", "", "Kênh cập nhật: " + (beta ? "Beta" : "Stable")), toggle);
    }
    if (remotes[p.public_key]) { const at = p.wg_ip + (remotes[p.public_key] === 3389 ? "" : `:${remotes[p.public_key]}`), line = make("small", "state-ok", `Cho phép RDP: ${at}`); line.title = "Người dùng máy này đã bật Remote Desktop cho dải VPN. Mở mstsc và nhập địa chỉ này."; who.append(line); }
    if (twins.includes(p.wg_ip)) who.append(make("small", "shareWarn", "Có thể hai máy đang dùng chung config này"));
    if (limits.has(p.public_key)) { const end = limits.get(p.public_key); who.append(make("small", end * 1000 <= Date.now() ? "shareWarn" : "", end * 1000 <= Date.now() ? "Đã hết hạn dùng" : `Dùng tới hết ${lastDayText(end)}`)); }
    const status = cell(row, ""); status.dataset.sourceStatus = "1";
    cell(row, "—").className = "usage";
    const gatewayCell = cell(row, ""); gatewayCell.className = "nasOnly";
    if (p.active) {
      const open = make("button", "gatewayButton"); open.dataset.gateways = p.role === "client" ? "client" : "manager";
      open.onclick = () => run(() => showPeerDetail(p.wg_ip)); gatewayCell.appendChild(open);
      if (["client", "gateway", "dual"].includes(p.role)) { const using = make("div", "usingRoutes"); using.dataset.using = "1"; gatewayCell.append(using); }
    } else gatewayCell.textContent = "—";
    const actions = cell(row, "");
    const more = make("details", "moreActions"); more.append(make("summary", "", "Khác")); more.firstChild.setAttribute("aria-label", "Thao tác khác với " + (p.label || p.wg_ip));
    more.ontoggle = () => { more.firstChild.textContent = more.open ? "Đóng" : "Khác"; more.firstChild.setAttribute("aria-label", (more.open ? "Đóng thao tác khác với " : "Thao tác khác với ") + (p.label || p.wg_ip)); };
    if (opened.has(p.public_key) && !managed.has(p.public_key)) {
      const show = make("button", "", "QR / config"); show.onclick = () => run(() => showConfig(p)); actions.appendChild(show);
    }
    if (opened.has(p.public_key)) {
      const edit = make("button", "", "Sửa"); edit.title = "Tên, IP, DNS, NAS và dải mạng"; edit.onclick = () => location.assign(`/controller/settings?edit=${encodeURIComponent(p.wg_ip)}#add`); actions.appendChild(edit);
    }
    if (p.role !== "pending") {
      const move = make("button", "", "Đổi IP"); move.onclick = () => run(() => changeAddress(p)); (opened.has(p.public_key) ? more : actions).appendChild(move);
    }
    if (p.active && ["gateway", "dual"].includes(p.role)) {
      const wake = make("button", "", "Bật máy (WoL)"); wake.title = "Bật một máy tính đang tắt trong mạng LAN của gateway này"; wake.onclick = () => run(() => showWake(p)); actions.appendChild(wake);
    }
    const detail = make("button", opened.has(p.public_key) ? "nasOnly" : "", "Quyền"); detail.title = "Nhãn, quyền trên từng NAS và AllowedIPs"; detail.onclick = () => run(() => showPeerDetail(p.wg_ip)); actions.appendChild(detail);
    if (p.role === "pending") {
      const del = document.createElement("button"); del.textContent = "Xóa chờ"; del.className = "danger";
      del.onclick = () => run(async () => {
        const {etag} = await api(`/peers/${p.wg_ip}`);
        if (!confirm(`Xóa bản ghi chờ ${p.wg_ip}?`)) return;
        await api(`/peers/${p.wg_ip}`, "DELETE", undefined, etag); await refresh(); notice("Đã xóa bản ghi chờ.");
      }); actions.appendChild(del);
    }
    if (opened.has(p.public_key) && !managed.has(p.public_key) && !locked.get(p.public_key)) {
      const share = make("button", "", "Chia sẻ link"); share.onclick = () => showShare(p); more.appendChild(share);
    }
    if (locked.has(p.public_key)) {
      const stopped = locked.get(p.public_key), lock = make("button", "", stopped ? "Mở khóa" : "Tạm khóa");
      lock.onclick = () => run(async () => {
        if (!stopped && !confirm(`Tạm khóa ${p.label || p.wg_ip}?\n\nThiết bị mất kết nối ngay. IP và config được giữ, mở khóa là dùng lại được.`)) return;
        await vps("pause-peer", {wg_ip: p.wg_ip, public_key: p.public_key, pause: !stopped}); await refresh(); notice(stopped ? "Đã mở khóa." : "Đã tạm khóa.");
      }); (stopped ? actions : more).appendChild(lock);
    }
    if (managed.has(p.public_key) || ["gateway", "dual"].includes(p.role) && agentOf(p.wg_ip).version) {
      const word = make("button", "", "Mật khẩu, OTP agent"); word.onclick = () => showAgentPassword(p); more.append(word);
    }
    if (p.role !== "pending") {
      const check = make("button", "", "Chẩn đoán"), use = make("button", "", "Lưu lượng"); check.onclick = () => run(() => showDiagnosis(p)); use.onclick = () => run(() => showTraffic(p)); more.append(check, use);
      if (locked.has(p.public_key)) { const limit = make("button", "", "Hạn dùng"); limit.onclick = () => showLimit(p, limits.get(p.public_key)); more.append(limit); }
    }
    if (p.role !== "pending") {
      const erase = document.createElement("button"); erase.textContent = "Xóa thiết bị"; erase.className = "danger";
      erase.onclick = () => run(async () => {
        const gateway = ["gateway", "dual"].includes(p.role) ? "\n\nĐây là gateway: agent trên máy này sẽ mất kết nối tới Controller. Hãy ngừng quản lý trên máy đó trước." : "";
        if (!confirm(`Xóa hẳn ${p.label ? p.label + " · " : ""}${p.wg_ip}?\n\nThiết bị bị gỡ khỏi WireGuard của VPS, mọi quyền bị xóa và các agent gỡ theo ở lần đồng bộ tới. IP được dùng lại cho máy khác.${gateway}`)) return;
        const answer = await vps("delete-peer", {wg_ip: p.wg_ip, public_key: p.public_key});
        await refresh(); notice(`Đã xóa ${p.wg_ip}.` + (answer.own ? "" : " Nếu thiết bị do WGDashboard tạo, hãy xóa cả ở đó, nếu không nó sẽ xuất hiện lại."));
      }); more.appendChild(erase);
    }
    if (p.active && p.role === "client") {
      const revoke = document.createElement("button"); revoke.textContent = "Thu hồi mọi quyền"; revoke.className = "danger nasOnly";
      revoke.onclick = () => run(async () => {
        const {data, etag} = await api(`/revoke-all-preview/${p.wg_ip}`);
        if (!data.gateways.length) { notice("Thiết bị chưa có quyền trên gateway."); return; }
        if (!confirm(`Thu hồi quyền ${p.wg_ip} trên: ${data.gateways.join(", ")}?\nAgent cũ có thể giữ thiết bị trong WireGuard.`)) return;
        await api(`/revoke-all/${p.wg_ip}`, "POST", undefined, etag);
        await refresh(); notice("Đã thu hồi quyền trong Controller. Kiểm tra trạng thái gateway.");
      }); more.prepend(more.firstChild, revoke);
    }
    if (more.children.length > 1) actions.appendChild(more);
    $("peerRows").appendChild(row);
  }
  applyPeerFilters();
  await Promise.all([refreshTraffic(), refreshSyncStatus(false), refreshGatewayAdmin(), loadAudit()]);
}
let auditCursor = null;
let auditRequest = 0;
async function loadAudit(append = false) {
  const request = ++auditRequest;
  const params = new URLSearchParams({limit: "25"});
  const operation = $("auditOperation").value, target = $("auditTarget").value.trim();
  if (operation) params.set("operation", operation);
  if (target) params.set("target", target);
  if (append && auditCursor) params.set("before", String(auditCursor));
  const page = (await api("/audit-page?" + params.toString())).data;
  if (request !== auditRequest) return;
  auditCursor = page.next_before;
  $("auditMore").hidden = !auditCursor;
  const audit = page.audit;
  const history = $("audit");
  if (!append) history.replaceChildren();
  if (!audit.length && !append) history.textContent = "Chưa có thay đổi phù hợp.";
  for (const a of audit) {
    const detail = document.createElement("details");
    const title = document.createElement("summary");
    title.textContent = `${formatTime(a.time)} · ${a.text}`;
    detail.appendChild(title);
    const diff = document.createElement("pre");
    diff.textContent = JSON.stringify({before: a.before, after: a.after}, null, 2);
    detail.appendChild(diff);
    if (["grant", "revoke"].includes(a.operation)) {
      const restore = document.createElement("button"); restore.textContent = "Xem trước khôi phục quyền";
      restore.onclick = () => run(() => restorePermission(a.id)); detail.appendChild(restore);
    }
    history.appendChild(detail);
  }
}
async function restorePermission(id) {
  const {data, etag} = await api(`/audit/${id}/restore-preview`);
  const b = data.before, a = data.after;
  const state = x => x.effective ? "Có quyền" : "Không có quyền";
  if (!confirm(`Khôi phục quyền hiệu lực?\n${a.gateway} → ${a.peer}\nHiện tại: ${state(b)}\nSau: ${state(a)}`)) return;
  await api(`/links/${a.gateway}/${a.peer}`, a.effective ? "PUT" : "DELETE", undefined, etag);
  await refresh(); notice("Đã lưu quyền khôi phục và audit mới.");
}
async function run(fn) { try { await fn(); } catch (e) { notice(e.message, true); } }
$("refresh").onclick = () => run(refresh);
$("auditFilter").onsubmit = event => { event.preventDefault(); run(() => loadAudit()); };
$("auditReset").onclick = () => {
  $("auditOperation").value = ""; $("auditTarget").value = ""; run(() => loadAudit());
};
$("auditMore").onclick = () => run(() => loadAudit(true));
$("add").onsubmit = event => { event.preventDefault(); run(async () => {
  await api("/peers", "POST", {wg_ip: $("ip").value.trim(), public_key: $("key").value.trim(), label: $("label").value.trim()});
  $("add").reset(); await refresh(); notice("Đã lưu bản ghi chờ.");
}); };
$("logout").onclick = () => run(async () => { await fetch("/controller/api/logout", {method: "POST", headers: {"X-Setup": "1", "Content-Type": "application/json"}, body: "{}"}); location.assign("/controller/"); });
showView();
run(refresh);

setInterval(() => { if (!document.hidden) refreshSyncStatus(); }, 60000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) refreshSyncStatus();
});
setInterval(() => {
  if (!document.hidden) refreshHealth();
}, 2000);
