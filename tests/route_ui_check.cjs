// Browser check for the Controller route page. Set EDGE_PATH on other platforms.
const fs = require("fs"), os = require("os"), path = require("path"), http = require("http");
const {spawn} = require("child_process");
const html = fs.readFileSync("app/next/controller/ui.html", "utf8");
const style = (html.match(/<style>[\s\S]*?<\/style>/g) || []).join("\n");
const nav = html.match(/<nav class="tabs"[\s\S]*?<\/nav>/)[0];
const panel = html.match(/<section class="panel" id="routePanel"[\s\S]*?<\/section>/)[0].replace(" hidden>", ">");
const ui = fs.readFileSync("app/next/controller/ui.js","utf8");
const managerStyle = fs.readFileSync("app/next/agent/nas_manager.html","utf8").match(/<style>([\s\S]*?)<\/style>/)[1];
const consoleStyle = fs.readFileSync("app/next/agent/nas_traffic_view.py","utf8").match(/CSS = """([\s\S]*?)"""/)[1];
const filterCode = ui.slice(ui.indexOf("function applyPeerFilters()"),ui.indexOf('$("filterGateway").onchange'));
const sourceCode = ui.slice(ui.indexOf("function renderSources("),ui.indexOf("function peerName("));
const mock = `
const source = "10.8.0.2";
const targets = ["10.8.0.1","10.8.0.3","10.8.0.4","10.8.0.5","1.1.1.1","8.8.8.8"];
const names = {[source]:"upc","10.8.0.1":"Controller","10.8.0.3":"Gateway nhà",
  "10.8.0.4":"Laptop","10.8.0.5":"Máy kho"};
const cell = (target,i) => ({source,target,state:"done",last:{at:Date.now()/1000,
  result:{ping:{status:"ok",sent:4,received:i===3?0:4}}},
  analysis:{avg:[18,24,86,null,32,41][i],loss:i===3?100:0,quality:i===3?"bad":i===2?"warn":"good",
    paths:i===3?{direct:{ms:null,loss:100,kind:"measured"},via:{ms:64,loss:0,kind:"estimated"}}:{}}});
const presence = {[source]:{endpoint_sources:{[targets[3]]:{source:"p2p_agent",age_seconds:12}}}};
const fixture={source,sources:[source],names,cells:targets.map(cell),round:{id:"r1",created:Date.now()/1000},
  summary:{avg:40.2,p95:86,devices:{ok:4,slow:1,lost:1,unknown:0}},
  sync:{nodes:[{source,supported:true,online:true,seen:Date.now()/1000}],
    edges:[{a:source,b:"10.8.0.3",ms:18,seen:Date.now()/1000}]}};
let starts=0, devicePending=false;
async function vps(action, body) {
  if(action==="device-ping") {
    if(body.start) starts++;
    if(devicePending) return {agents:{g:"ready",p:"ready"},checks:{g:{p:{status:"sent"}}},
      controller:{p:{status:"new"}}};
    return {agents:{g:"ready",p:"ready"},checks:{g:{p:{status:"ok",times:[12,18],avg_ms:15}}},
      controller:{p:{status:"ok",times:[18,22],avg_ms:20}}};
  }
  if(action==="trace-create") return {id:"sample"};
  if(action==="trace-view") return {state:"done",target:"10.8.0.1",result:{hops:[[null,null],["10.8.0.1",14]],elapsed:120}};
  if(action==="route-create") return {round:fixture.round.id};
  if(window.framesForPing) {
    const elapsed=performance.now()-window.started;
    const frame=framesForPing.findLast(f=>f.at<=elapsed) || framesForPing[0];
    return {...structuredClone(fixture), cells:frame.cells};
  }
  return structuredClone(fixture);
}
`;
const server = http.createServer((req, res) => {
  if (req.url === "/samples" && process.env.PING_SAMPLES) {
    res.setHeader("Content-Type","application/json");
    return res.end(fs.readFileSync(process.env.PING_SAMPLES));
  }
  if (req.url === "/route_matrix.js") {
    res.setHeader("Content-Type", "text/javascript");
    return res.end(fs.readFileSync("app/next/controller/route_matrix.js"));
  }
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.end(`<!doctype html><html lang="vi"><head><meta name="viewport" content="width=device-width, initial-scale=1">${style}</head>
    <body><main>${nav}${panel}</main><script>${fs.readFileSync("app/common/suite.js","utf8")}</script><script>${mock}</script><script src="/route_matrix.js"></script>
    <div data-peer="p"><small data-ping-gateway="g"></small></div>
    <div data-peer="p"><small data-ping-gateway="controller"></small></div>
    <script>${fs.readFileSync("app/next/controller/peer_checks.js","utf8")}</script>
    <script>
    window.checkDeviceSources=async()=>{
      const row=document.createElement("tr");
      row.dataset.peer="p"; row.dataset.search="";
      const cell=document.createElement("td");
      cell.innerHTML='<span data-source-status></span><span class="peerEndpoint"></span>';
      row.append(cell);
      const fields={filterGateway:{value:""},filterPresence:{value:""},filterText:{value:""},
        peerRows:{querySelectorAll:()=>[row]},peerFilterCount:{}};
      const $=id=>fields[id], nameOf=id=>id;
      const presence={p:{state:"online",public_ip:"203.0.113.1",public_handshake:123,
        gateways:["g","dark"],gateway_states:{g:"online",dark:"offline"},controller_state:"online",
        controller_rate:[500000,500000],controller_traffic:true,gateway_traffic:{g:true,dark:false},
        gateway_rates:{g:[1,1],dark:[0,0]},endpoint_sources:{g:{source:"p2p_agent",age_seconds:12}}}};
      ${filterCode}
      ${sourceCode}
      applyPeerFilters();
      const endpoint=row.querySelector(".peerEndpoint").textContent;
      const ping=[...row.querySelectorAll("[data-ping-gateway]")].map(n=>n.dataset.pingGateway);
      const sources=cell.querySelector("[data-source-status]");
      const controller=sources.querySelector('[data-source-key="controller"]');
      const gateway=sources.querySelector('[data-source-key="g"]');
      const fast=controller.querySelector(".presenceTraffic"), slow=gateway.querySelector(".presenceTraffic");
      const ms=gateway.querySelector("[data-ping-gateway]");
      row.style.display="block";document.body.append(row);
      const widths=["1 ms","12 ms","123 ms","-"].map(text=>{
        ms.textContent=text;
        const box=ms.getBoundingClientRect();
        return [box.width,box.left,box.top,row.getBoundingClientRect().height].join(",");
      });
      const fixed=ms.getBoundingClientRect().width>0 && new Set(widths).size===1;
      const endpointSourceOK=["handshake_vps","p2p_agent","lan","ddns","relay"].every(source=>{
        presence.p.endpoint_sources.g={source,age_seconds:12}; applyPeerFilters();
        const caption=gateway.children[2].textContent, tooltip=gateway.title;
        return caption==="g" && !/Bắt tay VPS|P2P qua agent|DDNS|LAN|giây/.test(caption+" "+tooltip);
      });
      row.remove();ms.textContent="18 ms";
      const speedOK=fast.classList.contains("active") && slow.classList.contains("active") &&
        parseFloat(fast.style.getPropertyValue("--traffic-period"))<parseFloat(slow.style.getPropertyValue("--traffic-period")) &&
        +fast.style.getPropertyValue("--traffic-light")>+slow.style.getPropertyValue("--traffic-light");
      presence.p.gateway_rates.g=[0,1]; presence.p.controller_rate=[1000000,0];
      presence.p.gateway_traffic.g=false; presence.p.controller_traffic=false; applyPeerFilters();
      const handshakeLit=gateway.querySelector(".presenceDot").classList.contains("online");
      const stable=controller===sources.querySelector('[data-source-key="controller"]') &&
        gateway===sources.querySelector('[data-source-key="g"]') && ms.textContent==="18 ms" &&
        handshakeLit &&
        !fast.classList.contains("active") && !slow.classList.contains("active");
      const dark=sources.querySelector('[data-source-key="dark"]');
      const offlineInitial=dark.querySelector("[data-ping-gateway]").textContent==="-" &&
        !dark.querySelector(".presenceDot").classList.contains("online");
      presence.p.gateway_states.g="offline"; presence.p.state="offline"; applyPeerFilters();
      const cleared=ms.textContent==="-" && !gateway.querySelector(".presenceDot").classList.contains("online");
      return endpoint==="203.0.113.1" && ping.includes("g") && ping.includes("controller") &&
        ping.includes("dark") && fixed && endpointSourceOK && offlineInitial && cleared && speedOK && stable && row.querySelector(".peerEndpoint").textContent==="Chưa có IP public";
    };
    </script></body></html>`);
});
const delay = ms => new Promise(r => setTimeout(r, ms));
async function main() {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "wg-route-ui-"));
  let browser, ws;
  try {
    await new Promise(r => server.listen(0, "127.0.0.1", r));
    const exe = process.env.EDGE_PATH || "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe";
    browser = spawn(exe, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
      "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], {windowsHide:true,stdio:"ignore"});
    let error; browser.on("error", e => { error=e; });
    const portFile = path.join(profile, "DevToolsActivePort");
    for (let i=0; i<150 && !fs.existsSync(portFile) && !error; i++) await delay(100);
    if (error) throw error;
    const port = fs.readFileSync(portFile, "utf8").split("\n")[0];
    const tab = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, {method:"PUT"})).json();
    ws = new WebSocket(tab.webSocketDebuggerUrl);
    await new Promise((r,j) => { ws.onopen=r; ws.onerror=j; });
    let id=0; const pending=new Map();
    ws.onmessage=e=>{const v=JSON.parse(e.data); if(pending.has(v.id)) {
      const [r,j]=pending.get(v.id); pending.delete(v.id); v.error?j(v.error):r(v.result);
    }};
    const send=(method,params={})=>new Promise((r,j)=>{const n=++id;pending.set(n,[r,j]);ws.send(JSON.stringify({id:n,method,params}));});
    const evaluate=async expression=>(await send("Runtime.evaluate",{expression,returnByValue:true})).result.value;
    await send("Emulation.setEmulatedMedia",{features:[{name:"prefers-reduced-motion",value:"reduce"}]});
    for (const width of [375, 1100]) {
      await send("Emulation.setDeviceMetricsOverride",{width,height:900,deviceScaleFactor:1,mobile:width===375});
      await send("Page.navigate",{url:`http://127.0.0.1:${server.address().port}/?width=${width}`});
      await delay(900);
      const result=await evaluate(`(()=>{
        const e=id=>document.getElementById(id), g=e("routeTopology");
        const before=[...g.querySelectorAll("circle[cx]")].map(n=>[n.getAttribute("cx"),n.getAttribute("cy")]);
        fixture.cells[0].analysis.avg=19;
        [...e("routeResults").querySelectorAll("button")].find(b=>b.textContent.includes("Máy kho")).click();
        const after=[...g.querySelectorAll("circle[cx]")].map(n=>[n.getAttribute("cx"),n.getAttribute("cy")]);
        return {width:innerWidth,scroll:document.documentElement.scrollWidth, nodes:before.length,
          stable:JSON.stringify(before)===JSON.stringify(after), labels:g.textContent,
          detail:e("routeDetail").textContent, noMatrix:!document.getElementById("routeModeMatrix") && !e("routeReduceMotion"),
          menu:!!document.querySelector('nav a[href="/#routes"]')};
      })()`);
      if (result.width!==width || result.scroll>width || result.nodes!==7 || !result.stable ||
          !result.labels.includes("18 ms") || !result.detail.includes("Trực tiếp") ||
          !result.detail.includes("P2P qua agent · 12 giây") || !result.noMatrix || !result.menu)
        throw Error("Route UI failed at "+width+" "+JSON.stringify(result));
      console.log(width+"px OK, 7 nodes, stable positions");
      if (!await evaluate(`!!document.querySelector("#routeSync details svg") &&
        document.querySelector("#routeSync details").textContent.includes("18 ms")`))
        throw Error("P2P topology missing at "+width);
      if (!await evaluate(`(()=>{
        const traffic=document.createElement("span"); traffic.className="presenceTraffic active";
        const target=document.createElement("span"); target.className="routeArrived";
        document.body.append(traffic,target);
        const ok=getComputedStyle(traffic).animationName==="presencePulse" &&
          getComputedStyle(target).animationName==="routeArrived";
        traffic.remove(); target.remove(); return ok;
      })()`)) throw Error("Animations disabled by reduced-motion at "+width);
      const checks=await send("Runtime.evaluate",{awaitPromise:true,returnByValue:true,expression:`(async()=>{
        const pause=()=>new Promise(r=>setTimeout(r,80));
        const el=id=>document.getElementById(id);
        el("traceIP").value="10.8.0.1"; el("peerTrace").requestSubmit(); await pause();
        if(!el("traceState").textContent.includes("Đã tới") || el("traceHops").children.length!==2 ||
          el("traceHops").firstChild.textContent!=="*") return "trace";
        const sample=document.querySelector("[data-ping-gateway]");
        location.hash="peers"; await pause();
        if(starts!==1 || !sample.textContent.includes("15 ms")) return "initial";
        if(document.querySelector('[data-ping-gateway="controller"]').textContent!=="20 ms") return "controller";
        devicePending=true;
        await new Promise(r=>setTimeout(r,10100));
        if(starts!==2) return "cycle";
        if(sample.textContent!=="15 ms" || document.querySelector('[data-ping-gateway="controller"]').textContent!=="20 ms") return "retained";
        devicePending=false;
        Object.defineProperty(document,"hidden",{value:true,configurable:true});
        document.dispatchEvent(new Event("visibilitychange")); await pause();
        await new Promise(r=>setTimeout(r,10100));
        if(starts!==2) return "hidden";
        delete document.hidden; document.dispatchEvent(new Event("visibilitychange")); await pause();
        if(starts!==3 || sample!==document.querySelector("[data-ping-gateway]")) return "resume";
        location.hash="routes"; await pause();
        return starts===3 && document.documentElement.scrollWidth<=innerWidth ? "ok":"left";
      })()`});
      if(checks.result.value!=="ok") throw Error("Device check "+width+" "+checks.result.description);
      console.log(width+"px trace, device timing and resume OK");
      if(!(await send("Runtime.evaluate",{expression:"checkDeviceSources()",awaitPromise:true,returnByValue:true})).result.value) throw Error("Device source and endpoint check "+width);
      for (const theme of ["light", "dark"]) {
        await send("Emulation.setEmulatedMedia",{features:[{name:"prefers-color-scheme",value:theme}]});
        if (!(await send("Runtime.evaluate",{expression:"checkDeviceSources()",awaitPromise:true,returnByValue:true})).result.value)
          throw Error("Device endpoint labels "+width+" "+theme);
        const lights=await evaluate(`(()=>{
          for(const css of ${JSON.stringify([managerStyle,consoleStyle])}) {
            const frame=document.createElement("iframe");frame.style.width="100%";document.body.append(frame);
            const d=frame.contentDocument, s=d.createElement("style");s.textContent=css;d.head.append(s);
            const dot=d.createElement("span"), light=d.createElement("span");dot.className="peer-dot connected";light.className="peer-traffic";d.body.append(dot,light);
            const style=()=>frame.contentWindow.getComputedStyle(light);
            WGTraffic.update(light,false,0,1000000);const idle=style().backgroundColor, quiet=style().animationName;
            WGTraffic.update(light,true,500000,500000);const active=style().animationName;
            WGTraffic.update(light,false,0,0);const off=style().backgroundColor;
            const ok=idle===off && quiet==="none" && active==="traffic-pulse" && dot.classList.contains("connected");frame.remove();if(!ok)return false;
          } return true;
        })()`);
        if(!lights) throw Error("Agent traffic lights failed at "+width+" "+theme);
      }
      console.log(width+"px agent traffic lights light/dark OK");
      const animation=await send("Runtime.evaluate",{awaitPromise:true,returnByValue:true,expression:`(async()=>{
        const e=id=>document.getElementById(id), graph=e("routeTopology");
        const cells=structuredClone(fixture.cells);
        cells[0].state="running"; cells[0].preview_ms=5;
        cells[1].analysis.avg=180;
        window.started=performance.now(); window.framesForPing=[{at:0,cells}];
        e("routeSourceCreate").click();
        for(let i=0;i<100;i++) {
          await new Promise(r=>setTimeout(r,20));
          const dots=[...graph.querySelectorAll(".routeSignal[visibility=visible]")];
          const fast=dots.find(d=>d.dataset.ms==="5"), slow=dots.find(d=>d.dataset.ms==="180");
          const lost=dots.find(d=>d.dataset.end==="lost");
          if(fast && slow && lost) {
            const bright=+fast.getAttribute("r")>+slow.getAttribute("r") &&
              +fast.getAttribute("opacity")>+slow.getAttribute("opacity") && lost.getAttribute("fill")==="#f17e89";
            await new Promise(r=>setTimeout(r,450));
            return bright && !fast.isConnected && slow.isConnected && lost.isConnected;
          }
        }
        return false;
      })()`});
      if(animation.result.value!==true) throw Error("Signal speed check "+width+" "+animation.result.description);
      await evaluate(`delete window.framesForPing; true`);
      console.log(width+"px signal speed, brightness and loss OK");
      if(process.env.PING_SAMPLES) {
        const timing=await send("Runtime.evaluate",{awaitPromise:true,returnByValue:true,expression:`(async()=>{
          const e=id=>document.getElementById(id), graph=e("routeTopology");
          const frames=await (await fetch("/samples")).json();
          window.started=performance.now(); window.framesForPing=frames;
          e("routeSourceCreate").click();
          let first, root, path, signal=false, flash=false, preview=false;
          while(performance.now()-started<18000) {
            await new Promise(r=>setTimeout(r,20));
            const edges=graph.querySelectorAll(".topoVisible");
            if(edges.length!==10) continue;
            if(!root) {root=graph.firstChild; path=edges[0];}
            if(root!==graph.firstChild || edges[0]!==path) throw Error("graph replaced");
            const ms=[...edges].map(p=>p.parentNode.querySelector("text").textContent);
            if(!first && ms.some(t=>t.endsWith(" ms"))) first=Math.round(performance.now()-started);
            signal ||= !!graph.querySelector(".routeSignal[visibility=visible]");
            flash ||= !!graph.querySelector(".routeArrived");
            preview ||= e("routeResults").textContent.includes("Đang ping · 18 ms");
            if(ms.filter(t=>t==="100%").length===2 && ms.filter(t=>t==="18 ms").length===8 &&
               !e("routeResults").textContent.includes("Đang ping")) {
              const last=Math.round(performance.now()-started);
              return {first,last,signal,flash,preview,always:!e("routeReduceMotion"),
                      fits:document.documentElement.scrollWidth<=innerWidth};
            }
          }
        })()`});
        const measured=timing.result.value;
        console.log(width,measured);
        if(!measured?.first || !measured.signal || !measured.flash || !measured.preview || !measured.always || !measured.fits)
          throw Error("Live route UI failed at "+width);
      }
      if (width===1100 && process.argv[2]) {
        await evaluate(`[...document.getElementById("routeResults").querySelectorAll("button")].find(b=>b.textContent.includes("Máy kho")).click(); true`);
        const metrics=await send("Page.getLayoutMetrics");
        const height=Math.min(2200,Math.ceil(metrics.cssContentSize.height));
        const shot=await send("Page.captureScreenshot",{format:"png",captureBeyondViewport:true,
          clip:{x:0,y:0,width,height,scale:1}});
        fs.writeFileSync(process.argv[2],Buffer.from(shot.data,"base64"));
      }
    }
  } finally {
    if(ws) ws.close(); if(browser) browser.kill(); server.close(); await delay(600);
    if(path.dirname(profile)===os.tmpdir() && path.basename(profile).startsWith("wg-route-ui-")) {
      try { fs.rmSync(profile,{recursive:true,force:true,maxRetries:5,retryDelay:200}); } catch {}
    }
  }
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
