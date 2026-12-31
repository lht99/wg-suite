(() => {
  "use strict";
  const el = id => document.getElementById(id);
  const internet = new Set(["1.1.1.1", "8.8.8.8"]);
  const panel = el("routePanel"), table = el("routeTable"), source = el("routeSource");
  let data = {cells: [], names: {}}, chosen = null, fingerprint = "", loading = false, filter = "", activeStat = "";
  let mode = "source", origin = "controller", pulses = new Set(), syncSeen = new Map(), pulseQueue = [], pulseTimer;
  const node = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text != null) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  };
  const name = id => internet.has(id) ? "Internet " + id : data.names[id] || id;
  const when = t => t ? new Date(t * 1000).toLocaleString("vi-VN") : "—";
  const syncNames = {"vpn-controller": "Trực tiếp tới Controller", vps: "Qua địa chỉ VPS",
    "node-relay": "Qua node VPN", ok: "Thành công", connect: "Không kết nối được",
    timeout: "Hết thời gian", invalid: "Phản hồi không hợp lệ", unavailable: "Chưa có đường",
    switch: "Chuyển đường", lost: "Mất kết nối", restored: "Đã nối lại", changed: "Đổi đường"};
  function drawSync() {
    const box = el("routeSync"), paths = (data.sync?.paths || []).filter(p => mode === "matrix" || p.source === origin);
    const events = (data.sync?.events || []).filter(p => mode === "matrix" || p.source === origin);
    box.replaceChildren();
    for (const p of (data.sync?.presence || []).filter(p => mode === "matrix" || p.source === origin)) {
      const line = node("p", name(p.source) + " → " + (p.node ? name(p.node) + " → " : "") +
        "Controller · " + (p.down ? "Mất kết nối từ " + when(p.down) : syncNames[p.path] || "Chưa rõ"));
      const sample = paths.find(x => x.source === p.source && x.path === p.path);
      const seen = syncSeen.get(p.source);
      if (!p.down && sample?.last_ok && seen && sample.last_ok > seen &&
          !el("routeReduceMotion").checked && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
        const track = node("span", null, "syncTrack");
        track.append(node("i", null, "syncDot")); line.append(track);
      }
      if (sample?.last_ok) syncSeen.set(p.source, sample.last_ok);
      box.append(line);
    }
    if (data.round?.created) box.append(node("small", "Vòng đo gần nhất · " + when(data.round.created)));
    for (const p of paths) box.append(node("p", name(p.source) + " · " + (syncNames[p.path] || p.path) +
      (p.node ? " · " + name(p.node) : "") + " · " + (syncNames[p.reason] || p.reason) +
      " · " + (p.ms == null ? "Chưa có độ trễ" : p.ms + " ms kết nối") + " · Lần thành công: " + when(p.last_ok)));
    const list = node("ul");
    for (const e of events.slice(0, 30)) list.append(node("li", when(e.at) + " · " + name(e.source) + " · " +
      (syncNames[e.kind] || e.kind) + " · " + (syncNames[e.path] || "Chưa rõ") +
      (e.node ? " · " + name(e.node) : "") + (e.duration ? " · " + e.duration + " giây" : "")));
    if (list.childNodes.length) box.append(list);
    if (!paths.length && !events.length) box.append(node("p", "Chưa có dữ liệu đường đồng bộ."));
  }
  const states = {pending: "Đang chờ", running: "Đang đo", skipped: "Không cần đo", unsupported: "Chưa hỗ trợ", offline: "Mất kết nối", expired: "Hết hạn", done: "Đã đo"};
  function tone(cell) {
    if (!cell || ["unsupported", "pending", "running"].includes(cell.state)) return "routeWarn";
    if (cell.state === "expired") return "routeBad";
    if (cell.analysis) return ({good: "routeGood", warn: "routeWarn", bad: "routeBad", unknown: "routeWarn"})[cell.analysis.quality] || "routeWarn";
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
    drawTopology();
  }
  const ns = "http://www.w3.org/2000/svg";
  function svg(tag, attrs = {}, text) {
    const n = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text != null) n.textContent = text;
    return n;
  }
  const color = c => ({"routeGood": "#63c79b", "routeBad": "#f17e89", "routeWarn": "#e5b65f"})[tone(c)];
  const canonical = id => id && id === data.controller ? "controller" : id;
  const quality = c => c.state === "expired" ? "bad" : c.state !== "done" ? "warn" :
    c.analysis?.quality === "unknown" ? "warn" : c.analysis?.quality;
  function visible(c) {
    if (!filter) return true;
    if (filter === "measured") return c.state === "done" && c.analysis?.loss != null;
    if (["ok", "slow", "lost", "unknown"].includes(filter)) {
      const m = c.analysis || {};
      const category = c.state !== "done" || m.loss == null ? "unknown" :
        m.loss === 100 ? "lost" : m.quality === "good" ? "ok" : "slow";
      return category === filter;
    }
    const stats = currentStats();
    if (filter === "slowest") return cellKey(c) === (stats.slowest?.source + "|" + stats.slowest?.target);
    if (filter === "bottleneck") {
      const id = stats.bottleneck;
      return !!id && (canonical(c.source) === id || canonical(c.target) === id);
    }
    return quality(c) === filter;
  }
  function currentStats() { return (mode === "source" ? data.source_summaries?.[origin] : data.summary) || {}; }
  function shown(c) { return (mode === "matrix" || c.source === origin) && visible(c); }
  function renderStats() {
    const s = currentStats(), slow = s.slowest;
    const ms = n => n == null ? "—" : n + " ms";
    const values = {avg: ms(s.avg), p95: ms(s.p95), loss: s.loss == null ? "—" : s.loss + "%",
      slowest: slow ? name(slow.source) + " → " + name(slow.target) + " · " + ms(slow.ms) : "—",
      good: s.counts?.good ?? 0, warn: s.counts?.warn ?? 0, bad: s.counts?.bad ?? 0,
      ok: s.devices?.ok ?? 0, slow: s.devices?.slow ?? 0, lost: s.devices?.lost ?? 0, unknown: s.devices?.unknown ?? 0,
      bottleneck: s.bottleneck ? name(s.bottleneck) : "Chưa xác định"};
    for (const b of el("routeStats").querySelectorAll("button")) {
      b.querySelector("strong").textContent = values[b.dataset.stat];
      b.setAttribute("aria-pressed", String(b.dataset.stat === activeStat));
    }
    el("routeClearFilter").hidden = !filter;
  }
  for (const b of el("routeStats").querySelectorAll("button")) b.onclick = () => {
    activeStat = activeStat === b.dataset.stat ? "" : b.dataset.stat;
    filter = activeStat ? b.dataset.routeFilter : "";
    render();
  };
  el("routeClearFilter").onclick = () => { filter = ""; activeStat = ""; render(); };
  function changeMode(next) {
    mode = next; filter = ""; activeStat = ""; chosen = null;
    render();
  }
  el("routeModeSource").onclick = () => changeMode("source");
  el("routeModeMatrix").onclick = () => changeMode("matrix");
  el("routeOrigin").onchange = e => { origin = e.target.value; chosen = null; filter = ""; activeStat = ""; render(); };
  function activate(n, fn) {
    n.setAttribute("tabindex", "0"); n.setAttribute("role", "button");
    n.addEventListener("click", fn);
    n.addEventListener("keydown", e => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fn(); }
    });
  }
  function drawTopology() {
    const box = el("routeTopology"), cells = (data.cells || []).filter(shown);
    box.replaceChildren();
    if (!cells.length) return;
    const ids = [...new Set(cells.flatMap(c => [canonical(c.source), canonical(c.target)]))];
    const width = 900, height = Math.max(560, ids.length * 26), cx = width / 2, cy = height / 2;
    const rx = cx - 145, ry = cy - 65, positions = new Map();
    ids.forEach((id, i) => {
      const a = 2 * Math.PI * i / ids.length - Math.PI / 2;
      positions.set(id, [cx + rx * Math.cos(a), cy + ry * Math.sin(a)]);
    });
    if (mode === "source") {
      const targets = ids.filter(id => id !== canonical(origin));
      positions.set(canonical(origin), [cx, cy]);
      targets.forEach((id, i) => {
        const a = 2 * Math.PI * i / Math.max(1, targets.length) - Math.PI / 2;
        positions.set(id, [cx + rx * Math.cos(a), cy + ry * Math.sin(a)]);
      });
    }
    const root = svg("svg", {viewBox: `0 0 ${width} ${height}`, "aria-label": "Sơ đồ đường đo toàn mạng"});
    const defs = svg("defs");
    for (const [id, col] of [["good", "#63c79b"], ["warn", "#e5b65f"], ["bad", "#f17e89"]]) {
      const marker = svg("marker", {id: "routeArrow" + id, viewBox: "0 0 10 10", refX: 9, refY: 5,
        markerWidth: 6, markerHeight: 6, orient: "auto-start-reverse"});
      marker.append(svg("path", {d: "M0 0 L10 5 L0 10 z", fill: col})); defs.append(marker);
    }
    root.append(defs);
    const runningKey = mode === "source" && !pulses.size ?
      cellKey(cells.find(c => c.state === "running") || {source: "", target: ""}) : null;
    for (const c of cells) {
      const a = positions.get(canonical(c.source)), b = positions.get(canonical(c.target));
      if (!a || !b || a === b) continue;
      const dx = b[0] - a[0], dy = b[1] - a[1], len = Math.hypot(dx, dy);
      const x = dx / len, y = dy / len, bend = 19;
      const d = `M${a[0]+12*x} ${a[1]+12*y} Q${(a[0]+b[0])/2-y*bend} ${(a[1]+b[1])/2+x*bend} ${b[0]-14*x} ${b[1]-14*y}`;
      const selected = cellKey(c) === chosen, col = color(c);
      const quality = tone(c) === "routeGood" ? "good" : tone(c) === "routeBad" ? "bad" : "warn";
      const g = svg("g", {"aria-label": name(c.source) + " đến " + name(c.target), opacity: selected ? 1 : .65});
      g.append(svg("path", {d, class: "topoVisible", fill: "none", stroke: col, "stroke-width": selected ? 5 : 2,
        "stroke-dasharray": c.state === "done" ? "none" : "5 5", "marker-end": "url(#routeArrow" + quality + ")"}));
      g.append(svg("path", {d, fill: "none", stroke: "transparent", "stroke-width": 12, "pointer-events": "stroke"}));
      const m = c.analysis || {}, describe = p => (p.ms == null ? (p.loss === 100 ? "Không trả lời · mất 100%" : "Chưa trả lời") :
        p.ms + " ms · mất " + p.loss + "%") + (p.kind === "estimated" ? " · ước lượng" : p.kind === "measured" ? " · đã đo" : "");
      const direct = m.paths?.direct, via = m.paths?.via;
      const metric = direct ? "Trực tiếp · " + describe(direct) : via ? "Qua Controller · " + describe(via) :
        describe({ms: m.avg, loss: m.loss});
      g.append(svg("text", {x: (a[0]+b[0])/2-y*bend, y: (a[1]+b[1])/2+x*bend-5,
        "text-anchor": "middle", "pointer-events": "none"}, metric));
      if (direct && via) g.append(svg("text", {x: (a[0]+b[0])/2-y*bend, y: (a[1]+b[1])/2+x*bend+12,
        "text-anchor": "middle", "pointer-events": "none"}, "Qua Controller · " + describe(via)));
      const completed = pulses.has(cellKey(c)), motion = !el("routeReduceMotion").checked && !matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (mode === "source" && (cellKey(c) === runningKey || completed) && motion) {
        const failed = completed && m.loss === 100;
        const signal = svg("circle", {r: 5, fill: failed ? "#f17e89" : "#fff", class: "routeSignal"});
        signal.append(svg("animateMotion", {path: d, dur: completed ? "1s" : "2s", fill: "freeze",
          keyPoints: "0;" + (failed ? ".55" : completed ? "1" : ".65"), keyTimes: "0;1", calcMode: "linear"}));
        g.append(signal);
      }
      g.append(svg("title", {}, name(c.source) + " → " + name(c.target) + " · " + states[c.state]));
      activate(g, () => { select(c); el("routeDetail").scrollIntoView({block: "nearest"}); });
      root.append(g);
    }
    for (const id of ids) {
      const [x, y] = positions.get(id), related = cells.filter(c => canonical(c.source) === id || canonical(c.target) === id);
      const col = related.some(c => tone(c) === "routeBad") ? "#f17e89" :
        related.some(c => tone(c) === "routeWarn") ? "#e5b65f" : "#63c79b";
      const g = svg("g", {"aria-label": name(id)});
      const pulse = cells.find(c => canonical(c.target) === id && pulses.has(cellKey(c)) && c.analysis?.loss !== 100);
      g.append(svg("circle", {cx: x, cy: y, r: 10, fill: "#192538", stroke: pulse ? color(pulse) : col,
        "stroke-width": 3, class: "topoVisible" + (pulse && !el("routeReduceMotion").checked ? " routeArrived" : "")}));
      const label = name(id), right = x >= cx;
      g.append(svg("text", {x: x + (right ? 15 : -15), y: y + 5, "text-anchor": right ? "start" : "end"},
        label.length > 20 ? label.slice(0, 19) + "…" : label));
      g.append(svg("title", {}, label));
      activate(g, () => {
        const c = related.find(v => canonical(v.source) === id) || related[0];
        if (c) { select(c); el("routeDetail").scrollIntoView({block: "nearest"}); }
      });
      root.append(g);
    }
    box.append(root);
  }
  el("routeReduceMotion").checked = matchMedia("(prefers-reduced-motion: reduce)").matches;
  el("routeReduceMotion").onchange = drawTopology;
  function drawDetail(c) {
    const graph = el("routeGraph"), detail = el("routeDetail");
    graph.replaceChildren(); detail.replaceChildren();
    if (!c) return;
    const last = c.last, result = last?.result, flow = node("div", null, "routeFlow");
    const add = (text, cls = "") => flow.append(node("span", text, "routeNode " + cls));
    const edge = cls => flow.append(node("span", "→", "routeEdge " + cls));
    add(name(c.source)); edge(tone(c)); add(name(c.target)); graph.append(flow);
    detail.append(node("h3", name(c.source) + " → " + name(c.target)));
    detail.append(node("p", states[c.state] + (last ? " · Lần đo gần nhất " + when(last.at) : "")));
    if (last && c.state !== "done") detail.append(node("p", "Kết quả bên dưới thuộc lần đo trước.", "muted"));
    for (const note of c.analysis?.notes || []) detail.append(node("p", note, "routeWarn"));
    for (const [key, label] of [["direct", "Trực tiếp"], ["via", "Qua Controller"]]) {
      const p = c.analysis?.paths?.[key];
      if (p) detail.append(node("p", label + " · " + (p.kind === "estimated" ? "Ước lượng từ hai phép đo" : "Đã đo") +
        " · " + (p.ms == null ? "Chưa có độ trễ" : p.ms + " ms") + " · " + (p.loss == null ? "Chưa rõ mất gói" : "Mất " + p.loss + "%")));
    }
    if (result?.ping) {
      const p = result.ping, m = c.analysis || {};
      detail.append(node("p", "Ping · " + (m.avg == null ? "Không trả lời" : "Trung bình " + m.avg + " ms") +
        (m.loss == null ? " · Chưa rõ mất gói" : " · Mất " + m.loss + "%") +
        (p.sent ? " · " + p.received + "/" + p.sent + " gói" : "")));
    }
    const diff = c.analysis?.comparison;
    if (diff) detail.append(node("p", "So với vòng trước · " +
      ({worse: "Xấu hơn", better: "Tốt hơn", same: "Ít thay đổi"})[diff.trend] +
      " · Mất gói " + diff.loss_delta + "%" + (diff.ms_delta == null ? "" : " · Độ trễ " + diff.ms_delta + " ms")));
    if (internet.has(c.target)) detail.append(node("p", "Nút ra: " + (last?.exit?.name || "Chưa xác định")));
  }
  function status(s) {
    return ({ok: "Hoàn tất", failed: "Không tới đích", missing: "Thiếu lệnh", timeout: "Hết thời gian", error: "Lỗi chạy lệnh"})[s] || "Chưa xác định";
  }
  function render() {
    const cells = data.cells || [], sources = [...new Set(cells.map(c => c.source))];
    const origins = data.sources || sources;
    if (!origins.includes(origin)) origin = origins[0] || "controller";
    drawSync();
    const originBox = el("routeOrigin");
    originBox.replaceChildren();
    for (const id of origins) { const opt = node("option", name(id)); opt.value = id; originBox.append(opt); }
    originBox.value = origin;
    el("routeOriginRow").hidden = mode !== "source";
    el("routeMatrixWrap").hidden = mode !== "matrix";
    el("routeTopoTitle").textContent = mode === "source" ? "Sơ đồ máy nguồn" : "Sơ đồ toàn mạng";
    el("routeModeSource").setAttribute("aria-pressed", String(mode === "source"));
    el("routeModeMatrix").setAttribute("aria-pressed", String(mode === "matrix"));
    renderStats();
    const targets = [...new Set(cells.map(c => c.target))].sort((a, b) => Number(internet.has(a)) - Number(internet.has(b)) || a.localeCompare(b));
    const lookup = new Map(cells.map(c => [cellKey(c), c]));
    table.replaceChildren(); source.replaceChildren();
    el("routeStatus").textContent = data.round ? "Vòng gần nhất · " + when(data.round.created) +
      (data.previous_round ? " · Vòng trước " + when(data.previous_round.created) : "") : "Chưa có vòng đo.";
    if (!cells.length) { drawDetail(null); drawTopology(); return; }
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
        if (!c || !shown(c)) td.textContent = "—";
        else {
          const m = c.analysis || {};
          const label = c.state !== "done" ? states[c.state] : m.avg != null ? m.avg + " ms" :
            m.loss === 100 ? "Không trả lời" : "Chưa rõ";
          const b = node("button", label, tone(c)); b.type = "button"; b.dataset.cell = cellKey(c);
          b.setAttribute("aria-label", name(s) + " đến " + name(t) + ": " + states[c.state]);
          if (c.state === "done" && m.loss != null) b.append(node("small", " · mất " + m.loss + "%"));
          if (c.last) b.title = "Lần đo gần nhất " + when(c.last.at);
          if (c.analysis?.notes?.length) b.append(node("div", c.analysis.notes[0], "muted"));
          if (internet.has(t)) b.append(node("div", "Qua: " + (c.state === "done" && c.last?.exit?.name || "Chưa xác định"), "muted"));
          b.onclick = () => select(c); td.append(b);
        }
        row.append(td);
      }
      body.append(row);
    }
    table.append(body);
    const current = lookup.get(chosen);
    const selected = current && shown(current) ? current : cells.find(shown);
    if (selected) select(selected);
    else { chosen = null; drawDetail(null); drawTopology(); }
  }
  source.onchange = () => {
    const c = data.cells.find(x => x.source === source.value && shown(x));
    if (c) select(c);
  };
  function nextPulse() {
    clearTimeout(pulseTimer); pulses.clear();
    while (pulseQueue.length) {
      const key = pulseQueue.shift();
      if (!(data.cells || []).some(c => cellKey(c) === key && c.source === origin && c.state === "done")) continue;
      pulses.add(key); drawTopology();
      pulseTimer = setTimeout(nextPulse, 1100);
      return;
    }
    drawTopology();
  }
  async function load() {
    if (loading || panel.hidden || document.hidden) return;
    loading = true;
    try {
      const next = await vps("route-view", {}), signature = JSON.stringify(next);
      if (signature !== fingerprint) {
        const before = new Map((data.cells || []).map(c => [cellKey(c), c]));
        const finished = (next.cells || []).filter(c => c.source === origin && c.state === "done" &&
          ["running", "pending"].includes(before.get(cellKey(c))?.state) &&
          before.get(cellKey(c))?.last?.round !== c.last?.round).map(cellKey);
        const wasPulsing = pulses.size > 0;
        pulseQueue.push(...finished.filter(k => !pulses.has(k) && !pulseQueue.includes(k)));
        data = next; fingerprint = signature; render();
        if (!wasPulsing && pulseQueue.length && mode === "source") nextPulse();
      }
    } catch (e) { el("routeStatus").textContent = e.message; }
    finally { loading = false; }
  }
  async function createRound(b, selected) {
    b.disabled = true;
    try { await vps("route-create", {source: selected}); fingerprint = ""; await load(); }
    catch (e) { el("routeStatus").textContent = e.message; }
    finally { b.disabled = false; }
  }
  el("routeCreate").onclick = e => createRound(e.currentTarget, "all");
  el("routeSourceCreate").onclick = e => createRound(e.currentTarget, origin);
  window.addEventListener("hashchange", load);
  load(); setInterval(load, 2000);
})();
