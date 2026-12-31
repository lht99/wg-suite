(() => {
  "use strict";
  const el = id => document.getElementById(id);
  const panel = el("routePanel"), originBox = el("routeOrigin");
  const internet = new Set(["1.1.1.1", "8.8.8.8"]);
  const states = {pending: "Đang chờ", running: "Đang đo", unsupported: "Chưa hỗ trợ",
    offline: "Offline", expired: "Hết hạn", skipped: "Không cần đo", done: "Đã đo"};
  let data = {cells: [], names: {}, sources: []}, origin = "", selected = "", signature = "";
  let loading = false, generation = 0, createdHere = "", queue = [], active = null, frame = 0;
  const observed = new Set(), paths = new Map(), nodes = new Map();
  const node = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text != null) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  };
  const svg = (tag, attrs = {}, text) => {
    const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [key, value] of Object.entries(attrs)) n.setAttribute(key, value);
    if (text != null) n.textContent = text;
    return n;
  };
  const name = id => internet.has(id) ? "Internet " + id : data.names?.[id] || id || "Chưa chọn";
  const when = t => t ? new Date(t * 1000).toLocaleString("vi-VN") : "—";
  const reduced = () => el("routeReduceMotion").checked || matchMedia("(prefers-reduced-motion: reduce)").matches;
  const cells = () => (data.cells || []).filter(c => c.source === origin);
  function tone(c) {
    if (c.state === "offline" || c.state === "expired") return "routeBad";
    if (c.state !== "done") return "routeWarn";
    if (c.analysis?.loss === 100) return "routeBad";
    return ({good: "routeGood", warn: "routeWarn", bad: "routeBad"})[c.analysis?.quality] || "routeWarn";
  }
  const color = c => ({routeGood: "#63c79b", routeWarn: "#e5b65f", routeBad: "#f17e89"})[tone(c)];
  function edgeLabel(c) {
    if (c.state !== "done") return "…";
    const m = c.analysis || {};
    if (m.loss === 100) return "100%";
    return m.avg == null ? "…" : m.avg + " ms";
  }
  function resultStatus(c) {
    if (c.state !== "done") return states[c.state] || c.state;
    const m = c.analysis || {}, ping = c.last?.result?.ping || {};
    if (ping.status === "missing") return "Thiếu lệnh Ping";
    if (m.loss === 100) return "Không trả lời · mất gói";
    if (m.loss > 0) return "Mất gói " + m.loss + "%";
    if (m.quality === "warn" || m.quality === "bad") return "Chậm";
    return m.loss == null ? "Chưa trả lời" : "Thông";
  }
  function detail(c) {
    selected = c?.target || "";
    const box = el("routeDetail");
    box.replaceChildren();
    if (!c) return;
    box.append(node("h3", name(origin) + " → " + name(c.target)));
    box.append(node("p", resultStatus(c)));
    if (c.last) box.append(node("p", "Lần đo · " + when(c.last.at)));
    const m = c.analysis || {};
    if (m.loss != null) box.append(node("p", "Mất gói " + m.loss + "%" + (m.avg == null ? "" : " · " + m.avg + " ms")));
    if (c.state === "done" && m.loss === 100) box.append(node("p", "Không trả lời", "routeBad"));
    else if (c.state === "done" && m.quality === "warn") box.append(node("p", "Chậm hoặc mất một phần gói", "routeWarn"));
    for (const [key, label] of [["direct", "Trực tiếp"], ["via", "Qua Controller"]]) {
      const p = m.paths?.[key];
      if (!p) continue;
      box.append(node("p", label + " · " + (p.kind === "estimated" ? "Ước lượng từ hai phép đo" : "Đã đo") +
        " · " + (p.ms == null ? "Chưa có độ trễ" : p.ms + " ms") +
        " · " + (p.loss == null ? "Chưa rõ mất gói" : "Mất " + p.loss + "%")));
    }
    for (const note of m.notes || []) box.append(node("p", note, "routeWarn"));
    if (internet.has(c.target)) box.append(node("p", "Nút ra: " + (c.last?.exit?.name || "Chưa xác định")));
    if (m.comparison) box.append(node("p", "So với vòng trước · " +
      ({worse: "Xấu hơn", better: "Tốt hơn", same: "Ít thay đổi"})[m.comparison.trend]));
  }
  function activate(n, fn) {
    n.setAttribute("tabindex", "0");
    n.setAttribute("role", "button");
    n.addEventListener("click", fn);
    n.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fn(); } });
  }
  function drawGraph() {
    const box = el("routeTopology"), items = cells().slice().sort((a, b) => a.target.localeCompare(b.target));
    box.replaceChildren(); paths.clear(); nodes.clear();
    if (!origin || !items.length) return;
    const narrow = matchMedia("(max-width: 600px)").matches;
    const w = narrow ? 360 : 860, h = Math.max(narrow ? 440 : 540, items.length * (narrow ? 44 : 40));
    const cx = w / 2, cy = h / 2, rx = narrow ? 123 : 290, ry = cy - 49;
    const root = svg("svg", {viewBox: `0 0 ${w} ${h}`, "aria-label": "Sơ đồ Ping máy nguồn"});
    const positions = items.map((c, i) => {
      const a = 2 * Math.PI * i / items.length - Math.PI / 2;
      return [cx + rx * Math.cos(a), cy + ry * Math.sin(a)];
    });
    items.forEach((c, i) => {
      const [x, y] = positions[i], dx = x - cx, dy = y - cy, len = Math.hypot(dx, dy);
      const x1 = cx + 12 * dx / len, y1 = cy + 12 * dy / len;
      const x2 = x - 12 * dx / len, y2 = y - 12 * dy / len;
      const g = svg("g", {"aria-label": name(c.target) + " · " + edgeLabel(c)});
      const d = `M${x1} ${y1} L${x2} ${y2}`;
      const path = svg("path", {d, stroke: color(c), "stroke-width": selected === c.target ? 4 : 2,
        fill: "none", "stroke-dasharray": c.state === "done" ? "none" : "5 5", class: "topoVisible"});
      g.append(path, svg("path", {d, stroke: "transparent", "stroke-width": 15, fill: "none"}));
      g.append(svg("text", {x: (x1 + x2) / 2 - dy / len * 8, y: (y1 + y2) / 2 + dx / len * 8,
        "text-anchor": "middle", "pointer-events": "none"}, edgeLabel(c)));
      activate(g, () => { detail(c); drawGraph(); });
      root.append(g); paths.set(c.target, path);
    });
    items.forEach((c, i) => {
      const [x, y] = positions[i], g = svg("g", {"aria-label": name(c.target)});
      const circle = svg("circle", {cx: x, cy: y, r: 9, fill: "#192538", stroke: color(c), "stroke-width": 3});
      g.append(circle, svg("text", {x, y: y - 15, "text-anchor": "middle"}, name(c.target).slice(0, narrow ? 15 : 26)));
      activate(g, () => { detail(c); drawGraph(); });
      root.append(g); nodes.set(c.target, circle);
    });
    root.append(svg("circle", {cx, cy, r: 12, fill: "#305482", stroke: "#8abaff", "stroke-width": 3}),
      svg("text", {x: cx, y: cy - 20, "text-anchor": "middle"}, name(origin).slice(0, 22)));
    root.append(svg("circle", {id: "routeSignal", r: 5, visibility: "hidden", "pointer-events": "none"}));
    box.append(root);
  }
  function stopSignals() {
    cancelAnimationFrame(frame); queue = []; active = null; observed.clear();
  }
  function animateNext() {
    if (active || reduced() || !queue.length) return;
    active = queue.shift();
    const event = active, started = performance.now();
    function tick(now) {
      const path = paths.get(event.target), dot = el("routeSignal");
      if (!path || !dot || reduced() || active !== event) { active = null; return; }
      const progress = Math.min(1, (now - started) / 750);
      const end = event.kind === "running" ? .65 : event.failed ? .55 : 1;
      const point = path.getPointAtLength(path.getTotalLength() * progress * end);
      dot.setAttribute("cx", point.x); dot.setAttribute("cy", point.y);
      dot.setAttribute("fill", event.failed ? "#f17e89" : "#fff");
      dot.setAttribute("visibility", "visible");
      if (progress < 1) { frame = requestAnimationFrame(tick); return; }
      if (event.kind === "done" && !event.failed) {
        const circle = nodes.get(event.target);
        if (circle) { circle.classList.remove("routeArrived"); void circle.getBoundingClientRect(); circle.classList.add("routeArrived"); }
      }
      if (!event.failed) dot.setAttribute("visibility", "hidden");
      active = null; animateNext();
    }
    frame = requestAnimationFrame(tick);
  }
  function observe() {
    if (!data.round) return;
    for (const c of cells()) {
      if (!["running", "done"].includes(c.state)) continue;
      const key = data.round.id + "|" + c.target + "|" + c.state;
      if (observed.has(key)) continue;
      observed.add(key);
      if (createdHere !== data.round.id || reduced()) continue;
      queue.push({target: c.target, kind: c.state, failed: c.state === "done" && c.analysis?.loss === 100});
    }
    animateNext();
  }
  function syncView() {
    const box = el("routeSync"), sync = data.sync || {};
    box.replaceChildren();
    const paths = (sync.paths || []).filter(p => p.source === origin);
    const events = (sync.events || []).filter(p => p.source === origin);
    const labels = {"vpn-controller": "Trực tiếp tới Controller", vps: "Qua địa chỉ VPS", "node-relay": "Qua node VPN",
      ok: "Thành công", connect: "Không kết nối được", timeout: "Hết thời gian", lost: "Mất kết nối",
      restored: "Đã nối lại", switch: "Chuyển đường", changed: "Đổi đường"};
    for (const p of paths) box.append(node("p", (labels[p.path] || p.path) +
      (p.node ? " · " + name(p.node) : "") + " · " + (p.ms == null ? "Chưa rõ độ trễ" : p.ms + " ms") +
      " · Lần thành công " + when(p.last_ok) + " · " + (labels[p.reason] || p.reason || "")));
    const list = node("ul");
    for (const e of events.slice(0, 30)) list.append(node("li", when(e.at) + " · " + (labels[e.kind] || e.kind) +
      " · " + (labels[e.path] || e.path || "Chưa rõ") + (e.duration ? " · " + e.duration + " giây" : "")));
    if (list.childNodes.length) box.append(list);
    if (!paths.length && !events.length) box.append(node("p", "Chưa có dữ liệu đường đồng bộ."));
  }
  function render() {
    originBox.replaceChildren();
    for (const id of data.sources || []) { const opt = node("option", name(id)); opt.value = id; originBox.append(opt); }
    originBox.value = origin;
    el("routeSourceCreate").disabled = !origin;
    el("routeStatus").textContent = data.round ? "Vòng gần nhất · " + when(data.round.created) : "Chưa có vòng đo cho máy này.";
    const s = data.summary || {};
    el("routeStats").replaceChildren(...[
      ["Máy thông", s.devices?.ok ?? 0], ["Máy chậm", s.devices?.slow ?? 0],
      ["Mất gói hoàn toàn", s.devices?.lost ?? 0], ["Chưa trả lời", s.devices?.unknown ?? 0],
      ["Độ trễ trung bình", s.avg == null ? "—" : s.avg + " ms"], ["Độ trễ p95", s.p95 == null ? "—" : s.p95 + " ms"]
    ].map(([label, value]) => { const card = node("div", null, "routeStat"); card.append(node("small", label), node("strong", value)); return card; }));
    const list = el("routeResults"); list.replaceChildren();
    for (const c of cells().slice().sort((a, b) => a.target.localeCompare(b.target))) {
      const b = node("button", name(c.target) + " · " + resultStatus(c), tone(c));
      b.type = "button"; b.onclick = () => { detail(c); drawGraph(); }; list.append(b);
    }
    detail(cells().find(c => c.target === selected) || null);
    drawGraph(); syncView();
  }
  async function load() {
    if (loading || panel.hidden || document.hidden) return;
    loading = true;
    const gen = generation, requested = origin;
    try {
      const next = await vps("route-view", requested ? {source: requested} : {});
      if (gen !== generation) return;
      const sig = JSON.stringify(next);
      if (sig !== signature) {
        data = next; signature = sig; origin = next.source || "";
        render(); observe();
      }
    } catch (e) { if (gen === generation) el("routeStatus").textContent = e.message; }
    finally { loading = false; if (gen !== generation) load(); }
  }
  originBox.onchange = () => {
    generation++; stopSignals(); origin = originBox.value; selected = ""; signature = ""; createdHere = "";
    data = {...data, cells: [], round: null, summary: {}}; render(); load();
  };
  el("routeReduceMotion").checked = matchMedia("(prefers-reduced-motion: reduce)").matches;
  el("routeReduceMotion").onchange = () => { stopSignals(); drawGraph(); };
  el("routeSourceCreate").onclick = async e => {
    const button = e.currentTarget, source = origin, gen = generation;
    if (!source) return;
    button.disabled = true;
    try {
      const result = await vps("route-create", {source});
      if (gen !== generation) return;
      stopSignals(); createdHere = result.round; signature = ""; selected = ""; await load();
    } catch (err) { el("routeStatus").textContent = err.message; }
    finally { button.disabled = !origin; }
  };
  window.addEventListener("hashchange", load);
  window.addEventListener("resize", drawGraph);
  load(); setInterval(load, 1000);
})();
