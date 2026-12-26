"use strict";
// Run with: node --test test_rules.js
const test = require("node:test");
const assert = require("node:assert");
const {diagnose, checkAllowedIps, formatAge} = require("../../../app/next/controller/rules.js");

const gw = (ip, over = {}) => ({wg_ip: ip, handshake_age_seconds: 20, export_age_seconds: 3, ack_age_seconds: 100,
  peer_report_age_seconds: 2, export_error_streak: 0, ...over});
const health = (gateways, over = {}) => ({runtime_age_seconds: 1, controller_snapshot_age_seconds: 1, gateways, peer_presence: {}, ...over});
const ids = h => diagnose(h).map(i => i.id);
const A = "100.100.100.100", B = "100.100.100.3";

test("healthy system has no issues", () => {
  assert.deepEqual(ids(health([gw(A), gw(B, {ack_age_seconds: null, peer_report_age_seconds: null})])), []);
});
test("silent agent: cause depends on handshake", () => {
  const dead = {export_age_seconds: 1080, ack_age_seconds: null, peer_report_age_seconds: 1080};
  const cause = over => diagnose(health([gw(A), gw(B, {...dead, ...over})]))[0];
  assert.equal(cause({}).id, "silent:" + B);
  assert.match(cause({}).detail, /agent trên máy này/);
  assert.match(cause({handshake_age_seconds: 4000}).detail, /đã tắt/);
  assert.match(cause({handshake_age_seconds: null}).detail, /Chưa đọc được/);
});
test("one live signal is enough to not be silent", () => {
  assert.deepEqual(ids(health([gw(A, {peer_report_age_seconds: 5000}), gw(B)])), []);
  assert.deepEqual(ids(health([gw(A, {export_age_seconds: 1000}), gw(B)])), ["export:" + A]);
  assert.deepEqual(ids(health([gw(A, {ack_age_seconds: 1300}), gw(B)])), ["ack:" + A]);
  assert.deepEqual(ids(health([gw(A, {export_error_streak: 3}), gw(B)])), ["errors:" + A]);
});
test("all gateways silent collapses into one issue", () => {
  const dead = {export_age_seconds: 2000, ack_age_seconds: null, peer_report_age_seconds: 2000};
  assert.deepEqual(ids(health([gw(A, dead), gw(B, dead)])), ["all-gateways"]);
});
test("stale sources never blame a gateway", () => {
  const dead = {export_age_seconds: 2000, ack_age_seconds: null, peer_report_age_seconds: 2000};
  assert.deepEqual(ids(health([gw(A), gw(B, dead)], {controller_snapshot_age_seconds: 500})), ["controller"]);
  const list = diagnose(health([gw(A), gw(B, dead)], {runtime_age_seconds: 500}));
  assert.deepEqual(list.map(i => i.id), ["silent:" + B, "runtime"]);
  assert.match(list[0].detail, /Chưa đọc được lần bắt tay/);
});
test("missing sources are information, not failures", () => {
  const list = diagnose(health([], {runtime_age_seconds: null, controller_snapshot_age_seconds: null}));
  assert.ok(list.every(i => i.severity === "info"));
});
test("waiting peers need a fresh report", () => {
  const presence = {"100.100.100.5": {gateways: [A], gateway_states: {}}, "100.100.100.6": {gateways: [A], gateway_states: {[A]: "offline"}}};
  const list = diagnose(health([gw(A)], {peer_presence: presence}));
  assert.equal(list[0].id, "waiting:" + A);
  assert.equal(list[0].evidence.length, 1);
  assert.deepEqual(ids(health([gw(A, {peer_report_age_seconds: 11})], {peer_presence: presence})), []);
});
test("configured and reported AllowedIPs differ", () => {
  const row = {gateway: A, peer: "100.100.100.5", configured: "100.100.100.5/32,10.0.0.0/8", reported: "100.100.100.5/32"};
  const list = diagnose(health([gw(A)], {route_mismatches: [row]}));
  assert.deepEqual(list.map(i => i.id), ["mismatch:" + A]);
  assert.match(list[0].evidence[0].value, /Cấu hình: .*10\.0\.0\.0\/8 · Thực tế: 100\.100\.100\.5\/32$/);
});
test("custom routes on a /32-only gateway are critical", () => {
  const list = diagnose(health([gw(B)]), [{gateway: B, peer: "100.100.100.5", allowed_ips: "100.100.100.5/32,10.0.0.0/8"}]);
  assert.equal(list[0].severity, "critical");
  assert.equal(list[0].action.ip, "100.100.100.5");
});
test("AllowedIPs validation", () => {
  const P = "100.100.100.5", others = [{peer: "100.100.100.6", allowed_ips: "100.100.100.6/32,10.0.0.0/8"}, {peer: P, allowed_ips: P + "/32"}];
  const level = (v, host) => checkAllowedIps(v, P, others, host).level;
  assert.equal(level(""), "ok");
  assert.equal(level(P + "/32, 192.168.1.0/24"), "ok");
  assert.equal(level("192.168.1.0/24", true), "warning");
  assert.equal(level(P + "/32", true), "ok");
  assert.equal(level("10.5.0.0/16"), "error");
  assert.match(checkAllowedIps("100.100.100.0/24, 1.1.1.1/32", P).message, /mạng VPN/);
  assert.equal(level("0.0.0.0/0"), "error");
  assert.equal(level("100.100.100.6"), "error");
  assert.match(checkAllowedIps("192.168.1.7/24", P).message, /192\.168\.1\.0\/24/);
  assert.match(checkAllowedIps("200.1.2.3/8", P).message, /200\.0\.0\.0\/8/);
  for (const bad of ["x", "fd00::/8", "1.2.3.4/33", "256.0.0.0/8", "01.0.0.0/8"]) assert.equal(level(bad), "error", bad);
  assert.equal(checkAllowedIps(Array.from({length: 32}, (_, i) => `192.168.${i}.0/24`).join(), P).level, "error");
});
test("formatAge", () => {
  assert.equal(formatAge(null), "Chưa có");
  assert.equal(formatAge(125), "2 phút trước");
});
