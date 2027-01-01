(() => {
  "use strict";
  const el = id => document.getElementById(id);
  const panel = el("routePanel"), originBox = el("routeOrigin");
  const internet = new Set(["1.1.1.1", "8.8.8.8"]);
  const states = {pending: "Đang chờ", running: "Đang đo", unsupported: "Chưa hỗ trợ",
    offline: "Offline", expired: "Hết hạn", skipped: "Không cần đo", done: "Đã đo"};
  let data = {cells: [], names: {}, sources: []}, origin = "", selected = "", signature = "";
  let loading = false, generation = 0, createdHere = "", graphKey = "", syncKey = "", timer;
  const dots = new Map(), paths = new Map(), nodes = new Map();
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
  const cells = () => (data.cells || []).filter(c => c.source === origin);
  function tone(c) {
    if (c.state === "offline" || c.state === "expired") return "routeBad";
    if (c.state !== "done") return "routeWarn";
    if (c.analysis?.loss === 100) return "routeBad";
    return ({good: "routeGood", warn: "routeWarn", bad: "routeBad"})[c.analysis?.quality] || "routeWarn";
  }
  const color = c => ({routeGood: "#63c79b", routeWarn: "#e5b65f", routeBad: "#f17e89"})[tone(c)];
  function edgeLabel(c) {
    if (c.state !== "done" && c.preview_ms != null) return c.preview_ms+" ms";
    if (c.state !== "done") return "…";
    const m = c.analysis || {};
    if (m.loss === 100) return "100%";
    return m.avg == null ? "…" : m.avg + " ms";
  }
  function resultStatus(c) {
    if (c.state === "running") return c.preview_ms != null ? "Đang ping · "+c.preview_ms+" ms" : "Đã gửi việc · Đang ping";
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
    const links = typeof presence === "undefined" ? {} : presence;
    const endpoint = links[origin]?.endpoint_sources?.[c.target] || links[c.target]?.endpoint_sources?.[origin];
    if (endpoint) {
      const sources = {handshake_vps: "Bắt tay VPS", p2p_agent: "P2P qua agent", lan: "LAN", ddns: "DDNS", relay: "Qua gateway/VPS"};
      box.append(node("p", "Nguồn endpoint · " + (sources[endpoint.source] || "Chưa xác định") +
        (Number.isFinite(endpoint.age_seconds) ? " · " + endpoint.age_seconds + " giây" : "")));
    }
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
    const key=JSON.stringify([origin,items.map(c=>c.target),matchMedia("(max-width: 600px)").matches]);
    if (graphKey===key) return;
    graphKey=key; stopSignals();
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
      activate(g, () => choose(c.target));
      root.append(g); paths.set(c.target, path);
    });
    items.forEach((c, i) => {
      const [x, y] = positions[i], g = svg("g", {"aria-label": name(c.target)});
      const circle = svg("circle", {cx: x, cy: y, r: 9, fill: "#192538", stroke: color(c), "stroke-width": 3});
      g.append(circle, svg("text", {x, y: y - 15, "text-anchor": "middle"}, name(c.target).slice(0, narrow ? 15 : 26)));
      activate(g, () => choose(c.target));
      root.append(g); nodes.set(c.target, circle);
    });
    root.append(svg("circle", {cx, cy, r: 12, fill: "#305482", stroke: "#8abaff", "stroke-width": 3}),
      svg("text", {x: cx, y: cy - 20, "text-anchor": "middle"}, name(origin).slice(0, 22)));

    box.append(root);
  }
  function choose(target) {
    detail(cells().find(c=>c.target===target));
    for(const [id,path] of paths) path.setAttribute("stroke-width",id===target?4:2);
  }
  function stopSignals() {
    for(const dot of dots.values()) dot.remove();
    dots.clear();
    for(const n of nodes.values()) n.classList.remove("routeArrived");
  }
  function updateGraph() {
    drawGraph();
    let delay=0;
    for(const c of cells()) {
      const path=paths.get(c.target), circle=nodes.get(c.target);
      const label=path.parentNode.querySelector("text"), value=edgeLabel(c);
      if(label.textContent!==value) label.textContent=value;
      path.parentNode.setAttribute("aria-label",name(c.target)+" · "+value);
      path.setAttribute("stroke",color(c));
      path.setAttribute("stroke-dasharray",c.state==="done"?"none":"5 5");
      circle.setAttribute("stroke",color(c));
      if(!createdHere || createdHere!==data.round?.id) continue;
      let dot=dots.get(c.target);
      if(!["running","done"].includes(c.state) || c.state==="done" && c.analysis?.loss==null) {
        dot?.remove(); continue;
      }
      if(!dot) {
        dot=svg("circle",{r:4,class:"routeSignal",fill:"white",visibility:"hidden"});
        dots.set(c.target,dot);
        path.ownerSVGElement.append(dot);
        travel(dot,path,circle,performance.now()+delay);
        delay+=25;
      }
      const ms=c.state==="done"?c.analysis?.avg:c.preview_ms;
      if(ms!=null) dot.dataset.ms=String(ms);
      else if(c.state==="done") delete dot.dataset.ms;
      if(ms!=null || c.state==="done") dot.dataset.end=c.analysis?.loss===100?"lost":"ok";
    }
  }
  function travel(dot,path,circle,start) {
    const len=path.getTotalLength();
    let began=0, progress=0;
    function tick(now) {
      if(!dot.isConnected) { dot.remove(); return; }
      if(now<start || !dot.dataset.end) return requestAnimationFrame(tick);
      const lost=dot.dataset.end==="lost", ms=Number(dot.dataset.ms);
      if(!began) began=now;
      const duration=Number.isFinite(ms)?Math.max(250,Math.min(1200,ms*10)):1200;
      const strength=1-(duration-250)/950;
      dot.setAttribute("r",3+3*strength);
      dot.setAttribute("opacity",.45+.55*strength);
      if(lost) dot.setAttribute("fill","#f17e89");
      circle.style.setProperty("--arrival-width", (4+5*strength)+"px");
      circle.style.setProperty("--arrival-glow", (1+5*strength)+"px");
      progress=Math.max(progress,Math.min(1,(now-began)/duration));
      const pos=(lost ? .5 : 1)*progress;
      const pt=path.getPointAtLength(len*pos);
      dot.setAttribute("cx",pt.x); dot.setAttribute("cy",pt.y);
      dot.setAttribute("visibility","visible");
      if(progress<1) return requestAnimationFrame(tick);
      if(lost) { dot.setAttribute("fill","#f17e89"); setTimeout(()=>dot.remove(),500); }
      else { dot.remove(); circle.classList.add("routeArrived"); }
    }
    requestAnimationFrame(tick);
  }
  function syncView() {
    const box = el("routeSync"), sync = data.sync || {};
    const key=JSON.stringify([origin,sync,data.names]);
    if(key===syncKey) return;
    syncKey=key;
    const open=box.querySelector("details")?.open;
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
    const topology=node("details"), title=node("summary","Quan hệ P2P dùng cho đường đồng bộ");
    topology.open=!!open;
    topology.append(title);
    const allNodes=node("ul"), links=node("ul");
    for (const n of sync.nodes || []) allNodes.append(node("li", name(n.source) + " · " +
      (!n.supported ? "Chưa hỗ trợ" : n.online ? "Online" : "Offline") + " · " + when(n.seen)));
    for (const edge of sync.edges || []) {
      if (edge.a !== origin && edge.b !== origin) continue;
      links.append(node("li", name(edge.a) + " ↔ " + name(edge.b) + " · " + edge.ms + " ms · " + when(edge.seen)));
    }
    const nearby=(sync.edges || []).filter(e=>e.a===origin || e.b===origin);
    if(nearby.length) {
      const graph=svg("svg",{viewBox:"0 0 600 600","aria-label":"Liên kết P2P của máy đang chọn"});
      graph.style.cssText="width:100%;max-width:600px;display:block";
      const positions=nearby.map((e,i)=>{
        const a=2*Math.PI*i/nearby.length-Math.PI/2;
        return [300+235*Math.cos(a),300+235*Math.sin(a)];
      });
      nearby.forEach((e,i)=>{
        const [x,y]=positions[i], other=e.a===origin?e.b:e.a;
        const line=svg("line",{x1:300,y1:300,x2:x,y2:y,stroke:e.ms<80?"#63c79b":e.ms<200?"#e5b65f":"#f17e89","stroke-width":3});
        line.append(svg("title",{},name(other)+" · "+e.ms+" ms · "+when(e.seen)));
        graph.append(line,svg("circle",{cx:x,cy:y,r:8,fill:"#60a5fa"}));
        const label=svg("text",{x,y:y-12,"text-anchor":"middle","font-size":12,fill:"currentColor"},name(other).slice(0,16));
        graph.append(label);
        if(nearby.length<=12) graph.append(svg("text",{x:(x+300)/2,y:(y+300)/2,"font-size":13,fill:"currentColor"},e.ms+" ms"));
      });
      graph.append(svg("circle",{cx:300,cy:300,r:12,fill:"#63c79b"}),svg("text",{x:300,y:285,"text-anchor":"middle",fill:"currentColor"},name(origin)));
      topology.append(graph);
    }
    topology.append(node("p","Máy trong mạng"), allNodes, node("p","Cạnh của máy đang chọn"), links);
    box.append(topology);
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
    const list = el("routeResults");
    const items = cells().slice().sort((a,b)=>a.target.localeCompare(b.target));
    const done = items.filter(c=>c.state==="done").length;
    const running = items.filter(c=>c.state==="running").length;
    if (running) el("routeStatus").textContent += " · Đang ping "+running+" đích · Xong "+done+"/controller/"+items.length;
    if (list.children.length !== items.length) list.replaceChildren();
    items.forEach((c,i) => {
      const b = list.children[i] || node("button");
      const label = name(c.target) + " · " + resultStatus(c);
      if (b.textContent !== label) b.textContent = label;
      b.className = tone(c);
      b.type = "button"; b.onclick = () => choose(c.target);
      if (!b.parentNode) list.append(b);
    });
    detail(cells().find(c => c.target === selected) || null);
    updateGraph(); syncView();
  }
  async function load() {
    clearTimeout(timer);
    if (loading || panel.hidden || document.hidden) { timer=setTimeout(load,1000); return; }
    loading = true;
    const gen = generation, requested = origin;
    try {
      const next = await vps("route-view", requested ? {source: requested} : {});
      if (gen !== generation) return;
      const sig = JSON.stringify(next);
      if (sig !== signature) {
        data = next; signature = sig; origin = next.source || "";
        render();
      }
    } catch (e) { if (gen === generation) el("routeStatus").textContent = e.message; }
    finally {
      loading=false;
      clearTimeout(timer);
      timer=setTimeout(load,gen!==generation?0:cells().some(c=>["pending","running"].includes(c.state))?150:1000);
    }
  }
  originBox.onchange = () => {
    generation++; stopSignals(); origin = originBox.value; selected = ""; signature = ""; createdHere = "";
    data = {...data, cells: [], round: null, summary: {}}; render(); load();
  };
  el("routeSourceCreate").onclick = async e => {
    const button = e.currentTarget, source = origin, gen = generation;
    if (!source) return;
    button.disabled = true;
    el("routeStatus").textContent = "Đang gửi yêu cầu…";
    try {
      const result = await vps("route-create", {source});
      if (gen !== generation) return;
      generation++; stopSignals(); createdHere = result.round; signature = ""; selected = "";
      el("routeStatus").textContent = "Đã gửi yêu cầu · Đang chờ máy nguồn";
      await load();
    } catch (err) { el("routeStatus").textContent = err.message; }
    finally { button.disabled = !origin; }
  };
  window.addEventListener("hashchange", load);
  window.addEventListener("resize", updateGraph);
  load();
})();
