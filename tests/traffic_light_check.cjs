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

test("traffic requires fresh handshake and both RX and TX", () => {
  const {update, light} = setup(), slow = light(), fast = light();
  for (const [online, rx, tx] of [[false, 100, 100], [true, 1000000, 0], [true, 0, 1000000], [true, 0, 0]]) {
    update(slow, online, rx, tx);
    assert(!slow.classList.contains("active"));
  }
  update(slow, true, 10, 10); update(fast, true, 500000, 500000);
  assert(slow.classList.contains("active"));
  assert(parseFloat(fast.props["--traffic-period"]) < parseFloat(slow.props["--traffic-period"]));
  update(fast, true, 0, 1000000);
  assert(!fast.classList.contains("active"));
});
