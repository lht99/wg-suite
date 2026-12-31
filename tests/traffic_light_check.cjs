const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

function setup() {
  let now = 0, timers = [];
  const context = {document: {getElementById: () => null}, performance: {now: () => now},
    setTimeout: fn => { timers.push(fn); return fn; }, clearTimeout: fn => { timers = timers.filter(t => t !== fn); }};
  vm.runInNewContext(fs.readFileSync("app/common/suite.js", "utf8"), context);
  function light() {
    const classes = new Set(), props = {};
    return {classList: {toggle: (k, on) => on ? classes.add(k) : classes.delete(k),
      remove: k => classes.delete(k), contains: k => classes.has(k)},
      style: {setProperty: (k, v) => { props[k] = v; }}, props};
  }
  return {update: context.WGTraffic.update, light, advance: n => { now += n; },
    expire: () => { const pending = timers; timers = []; pending.forEach(fn => fn()); }};
}

test("handshake, one-way traffic, smoothing and idle", () => {
  const {update, light, advance, expire} = setup(), slow = light(), fast = light();
  update(slow, false, 1000000);
  assert(!slow.classList.contains("lit")); assert(!slow.classList.contains("active"));
  update(slow, true, 0);
  assert(slow.classList.contains("lit")); assert(!slow.classList.contains("active"));
  update(slow, true, 10); update(fast, true, 1000000);
  assert(slow.classList.contains("active"));
  assert(parseFloat(fast.props["--traffic-period"]) < parseFloat(slow.props["--traffic-period"]));
  const before = parseFloat(fast.props["--traffic-period"]);
  update(fast, true, 10);
  assert(parseFloat(fast.props["--traffic-period"]) > before);
  advance(100); update(fast, true, 0); assert(fast.classList.contains("active"));
  advance(1500); expire(); assert(!fast.classList.contains("active")); assert(fast.classList.contains("lit"));
  update(fast, false, 1); assert(!fast.classList.contains("lit"));
});
