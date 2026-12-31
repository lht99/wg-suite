(() => {
  "use strict";
  const get = id => document.getElementById(id);
  const open = () => !document.hidden && location.hash === "#peers";
  let epoch = 0, timer, recent = {};
  const lastLabels = new Map();
  function label(agent, result) {
    if (agent === "offline" || result?.status === "offline") return "Mất kết nối";
    if (agent !== "ready") return "Chưa hỗ trợ";
    if (result?.status === "missing") return "Thiếu lệnh Ping";
    if (result?.status === "error") return "Lỗi Ping";
    if (!result?.times) return null;
    const times = result.times;
    if (!times.length) return "100%";
    const avg = Math.round(10 * times.reduce((a,b)=>a+b,0)/times.length)/10;
    return times.length<2 ? "Mất gói 50%" : avg+" ms";
  }
  function paint() {
    if (!open()) return;
    for (const n of document.querySelectorAll("[data-ping-gateway]")) {
      const gw=n.dataset.pingGateway, peer=n.closest("[data-peer]").dataset.peer;
      const key=JSON.stringify([peer,gw]);
      const agent=recent.agents?.[gw==="controller"?peer:gw];
      const result=gw==="controller"?recent.controller?.[peer]:recent.checks?.[gw]?.[peer];
      const value=agent ? label(agent,result) : null;
      if(value!=null) lastLabels.set(key,value);
      const text=lastLabels.get(key) || "";
      if (n.textContent !== text) n.textContent=text;
    }
  }
  async function refresh(token, due=0) {
    if (!open() || token!==epoch) return;
    const resume=!due, start=Date.now()>=due;
    if (start) due=Date.now()+10000;
    try {
      const data=await vps("device-ping",start?{start:resume?"resume":"yes"}:{});
      if (token!==epoch || !open()) return;
      recent=data;
    } catch {
      if (token!==epoch) return;
      recent={};
    }
    paint();
    const pending=Object.values(recent.checks || {}).some(row=>
      Object.values(row).some(r=>["sent","new"].includes(r.status))) ||
      Object.values(recent.controller || {}).some(r=>["sent","new"].includes(r.status));
    const wait=Math.max(0,due-Date.now());
    timer=setTimeout(()=>refresh(token,due),pending?Math.min(750,wait):wait);
  }
  function restart() {
    clearTimeout(timer);
    epoch++;
    if (open()) refresh(epoch);
  }
  window.addEventListener("peer-presence",paint);
  window.addEventListener("hashchange",restart);
  document.addEventListener("visibilitychange",restart);
  window.addEventListener("pagehide",()=>{epoch++;clearTimeout(timer);});
  window.addEventListener("pageshow",e=>{if(e.persisted) restart();});
  restart();

  const form=get("peerTrace"), state=get("traceState"), hops=get("traceHops");
  form.onsubmit=async event=>{
    event.preventDefault();
    const button=form.querySelector("button"), source=get("routeOrigin").value;
    if (button.disabled) return;
    button.disabled=true;
    hops.replaceChildren();
    state.textContent="Đang gửi việc…";
    try {
      const {id}=await vps("trace-create",{source,target:get("traceIP").value});
      const end=Date.now()+45000;
      while (Date.now()<end) {
        const row=await vps("trace-view",{id});
        if (row.state==="expired") break;
        const r=row.result;
        if (!r) {
          state.textContent=row.state==="sent"?"Đang Trace…":"Đã gửi việc · Chờ máy nguồn";
          await new Promise(resolve=>setTimeout(resolve,800));
          continue;
        }
        if (r.status==="missing") {state.textContent="Thiếu lệnh tracert hoặc traceroute trên máy nguồn.";return;}
        if (!r.hops) {state.textContent="Không chạy được Trace.";return;}
        for (const [ip,ms] of r.hops) {
          const li=document.createElement("li");
          li.textContent=ip ? ip+" · "+(ms==null?"*":ms+" ms") : "*";
          hops.append(li);
        }
        const reached=r.hops.at(-1)?.[0]===row.target;
        state.textContent=source+" → "+row.target+" · "+(reached?"Đã tới đích":"Dừng ở chặng "+r.hops.length)+
          " · "+r.elapsed+" ms"+(r.status==="timeout"?" · Hết thời gian":r.status==="error"?" · Lỗi lệnh":"");
        return;
      }
      state.textContent="Hết thời gian chờ máy nguồn.";
    } catch (e) {state.textContent=e.message;}
    finally {button.disabled=false;}
  };
})();
