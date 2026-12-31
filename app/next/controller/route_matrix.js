(() => {
  "use strict";
  const el = id => document.getElementById(id);
  const internet = new Set(["1.1.1.1", "8.8.8.8"]);
  const panel = el("routePanel"), table = el("routeTable"), source = el("routeSource");
  let data = {cells: [], names: {}}, chosen = null, fingerprint = "", loading = false;
  const node = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text != null) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  };
  const name = id => internet.has(id) ? "Internet " + id : data.names[id] || id;
  const when = t => t ? new Date(t * 1000).toLocaleString("vi-VN") : "—";
  const states = {pending: "Đang chờ", unsupported: "Chưa hỗ trợ", expired: "Hết hạn", done: "Đã đo"};
  function tone(cell) {
    if (!cell || cell.state === "unsupported" || cell.state === "pending") return "routeWarn";
    if (cell.state === "expired") return "routeBad";
    const ping = cell.last?.result?.ping;
    if (!ping || ping.status === "missing" || ping.status === "error") return "routeWarn";
    if (!ping.received) return "routeBad";
    return ping.received === ping.sent ? "routeGood" : "routeWarn";
  }
  const cellKey = c => c.source + "|" + c.target;
  function select(c) {
    chosen = cellKey(c);
    source.value = c.source;
    for (const b of table.querySelectorAll("button[data-cell]"))
      b.setAttribute("aria-pressed", String(b.dataset.cell === chosen));
    drawDetail(c);
  }
  function drawDetail(c) {
    const graph = el("routeGraph"), detail = el("routeDetail");
    graph.replaceChildren(); detail.replaceChildren();
    if (!c) return;
    const last = c.last, result = last?.result, flow = node("div", null, "routeFlow");
    const addNode = text => flow.append(node("span", text, "routeNode"));
    const edge = cls => flow.append(node("span", "→", "routeEdge " + cls));
    addNode(name(c.source));
    const hops = result?.trace?.hops || [];
    for (const hop of hops) {
      if (hop.ip === c.target) continue;
      edge(hop.ip ? "routeGood" : "routeWarn");
      addNode(hop.ip ? name(hop.ip) : "Chặng " + hop.hop + " chưa trả lời");
    }
    edge(tone(c)); addNode(name(c.target)); graph.append(flow);
    detail.append(node("h3", name(c.source) + " → " + name(c.target)));
    detail.append(node("p", states[c.state] + (last ? " · Lần đo gần nhất " + when(last.at) : "")));
    if (last && c.state !== "done") detail.append(node("p", "Sơ đồ và kết quả bên dưới thuộc lần đo trước.", "muted"));
    if (internet.has(c.target)) detail.append(node("p", "Nút ra theo route ở lần đo gần nhất: " + (last?.exit?.name || "Chưa xác định")));
    if (!result) return;
    const ping = result.ping, trace = result.trace;
    detail.append(node("p", ping.ms ? "Ping " + ping.received + "/" + ping.sent + " · " + ping.ms.join(", ") + " ms" : "Ping: " + status(ping.status)));
    detail.append(node("p", "Tracert: " + status(trace.status)));
    const list = node("ol");
    for (const hop of trace.hops || [])
      list.append(node("li", "Chặng " + hop.hop + " · " + (hop.ip ? name(hop.ip) : "Chưa trả lời") +
        (hop.ms.length ? " · " + hop.ms.join(", ") + " ms" : "")));
    if (list.childElementCount) detail.append(list);
  }
  function status(s) {
    return ({ok: "Hoàn tất", failed: "Không tới đích", missing: "Thiếu lệnh", timeout: "Hết thời gian", error: "Lỗi chạy lệnh"})[s] || "Chưa xác định";
  }
  function render() {
    const cells = data.cells || [], sources = [...new Set(cells.map(c => c.source))];
    const targets = [...new Set(cells.map(c => c.target))].sort((a, b) => Number(internet.has(a)) - Number(internet.has(b)) || a.localeCompare(b));
    const lookup = new Map(cells.map(c => [cellKey(c), c]));
    table.replaceChildren(); source.replaceChildren();
    el("routeStatus").textContent = data.round ? "Vòng gần nhất · " + when(data.round.created) : "Chưa có vòng đo.";
    if (!cells.length) { drawDetail(null); return; }
    const head = node("thead"), header = node("tr");
    header.append(node("th", "Nguồn / Đích"));
    for (const t of targets) header.append(node("th", name(t)));
    head.append(header); table.append(head);
    const body = node("tbody");
    for (const s of sources) {
      const option = node("option", name(s)); option.value = s; source.append(option);
      const row = node("tr"); row.append(node("th", name(s)));
      for (const t of targets) {
        const td = node("td"), c = lookup.get(s + "|" + t);
        if (!c) td.textContent = "—";
        else {
          const b = node("button", states[c.state], tone(c)); b.type = "button"; b.dataset.cell = cellKey(c);
          b.setAttribute("aria-label", name(s) + " đến " + name(t) + ": " + states[c.state]);
          if (c.last?.result?.ping?.ms) b.append(node("small", " · " + c.last.result.ping.received + "/4"));
          if (c.last) b.title = "Lần đo gần nhất " + when(c.last.at);
          if (internet.has(t)) b.append(node("div", "Qua: " + (c.state === "done" && c.last?.exit?.name || "Chưa xác định"), "muted"));
          b.onclick = () => select(c); td.append(b);
        }
        row.append(td);
      }
      body.append(row);
    }
    table.append(body);
    select(lookup.get(chosen) || cells[0]);
  }
  source.onchange = () => {
    const c = data.cells.find(x => x.source === source.value);
    if (c) select(c);
  };
  async function load() {
    if (loading || panel.hidden || document.hidden) return;
    loading = true;
    try {
      const next = await vps("route-view", {}), signature = JSON.stringify(next);
      if (signature !== fingerprint) { data = next; fingerprint = signature; render(); }
    } catch (e) { el("routeStatus").textContent = e.message; }
    finally { loading = false; }
  }
  el("routeCreate").onclick = async () => {
    const b = el("routeCreate"); b.disabled = true;
    try { await vps("route-create", {}); fingerprint = ""; await load(); }
    catch (e) { el("routeStatus").textContent = e.message; }
    finally { b.disabled = false; }
  };
  window.addEventListener("hashchange", load);
  load(); setInterval(load, 5000);
})();
