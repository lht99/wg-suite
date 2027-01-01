"use strict";
// The answers that came with the page, or together in one question. Every question of its own costs a trip to the VPS.
// The code of the pages asks with fetch() as always and gets such an answer at once.
const together = (() => {
  const ask = window.fetch.bind(window), page = location.pathname === "/controller/" ? "main" : "settings";
  let answers = {}, until = 0;
  const keep = found => { answers = found; until = performance.now() + 1500; };
  const fresh = () => performance.now() < until && Object.keys(answers).length > 0;
  try { keep(JSON.parse(document.getElementById("first").textContent)); } catch { /* Not signed in: nothing came along. */ }
  window.fetch = (path, options = {}) => {
    if ((options.method || "GET") !== "GET") { until = 0; return ask(path, options); }  // Something changes: ask again afterwards.
    const key = typeof path === "string" ? path.replace(/^\/controller(?=\/)/, "") : path;
    if (!fresh() || !Object.hasOwn(answers, key)) return ask(path, options);
    return Promise.resolve(new Response(JSON.stringify(answers[key]), {headers: {"Content-Type": "application/json"}}));
  };
  return async () => {
    if (fresh()) return;
    try { const r = await ask("/controller/api/together?" + page); if (r.ok) keep(await r.json()); } catch { /* Each question is then asked on its own. */ }
  };
})();
