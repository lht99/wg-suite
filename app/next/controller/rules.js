"use strict";
// Pure rules used by ui.js: no DOM and no network, so test_rules.js can run them in Node.

const LIMITS = {
  source: 120,      // a VPS snapshot older than this proves nothing about gateways
  handshake: 180,   // WireGuard handshake counted as recent (same as the presence lights)
  report: 120,      // peer reports normally arrive every 2 seconds
  export: 900, ack: 1200, streak: 3,  // same thresholds as /admin/v1/alerts
};

function formatAge(seconds) {
  if (seconds == null) return "Chưa có";
  if (seconds < 60) return `${seconds} giây trước`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} phút trước`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} giờ trước`;
  return `${Math.floor(seconds / 86400)} ngày trước`;
}

function evidence(label, age, limit) {
  return {label, value: formatAge(age), state: age == null ? "unknown" : age <= limit ? "ok" : "old"};
}

// health: GET /health. customRoutes: [{gateway, peer, allowed_ips}] on /32-only gateways.
function diagnose(health, customRoutes = [], name = ip => ip) {
  const issues = [];
  const add = issue => issues.push({evidence: [], action: null, ...issue});
  const controllerAge = health.controller_snapshot_age_seconds, runtimeAge = health.runtime_age_seconds;
  const controllerFresh = controllerAge != null && controllerAge <= LIMITS.source;
  const runtimeFresh = runtimeAge != null && runtimeAge <= LIMITS.source;

  // Without gateways nobody asks the Controller, so its snapshot is empty and says nothing.
  if (!controllerFresh && health.gateways.length) add({id: "controller", severity: controllerAge == null ? "info" : "critical",
    title: controllerAge == null ? "Chưa nhận trạng thái từ Controller" : "Controller ngừng cập nhật trạng thái",
    detail: "Kiểm tra container Controller trên VPS. Khi chưa có dữ liệu mới, trang này không kết luận về từng gateway.",
    evidence: [evidence("Trạng thái Controller", controllerAge, LIMITS.source)]});
  if (!runtimeFresh) add({id: "runtime", severity: runtimeAge == null ? "info" : "warning",
    title: runtimeAge == null ? "Chưa có dữ liệu WireGuard của VPS" : "VPS ngừng đọc trạng thái WireGuard",
    detail: "Kiểm tra tiến trình runtime_collector trên VPS. Bắt tay với VPS tạm thời không dùng để chẩn đoán.",
    evidence: [evidence("Dữ liệu WireGuard VPS", runtimeAge, LIMITS.source)]});

  const gateways = health.gateways.map(g => {
    const known = [g.export_age_seconds, g.peer_report_age_seconds, g.ack_age_seconds].filter(a => a != null);
    const lastSeen = known.length ? Math.min(...known) : null;
    const handshake = runtimeFresh ? g.handshake_age_seconds : null;
    const report = g.peer_report_age_seconds;
    const silent = lastSeen != null &&
      (lastSeen > LIMITS.export || (report != null && report > LIMITS.report && lastSeen > LIMITS.report));
    return {...g, lastSeen, handshake, silent, evidence: [
      evidence("Bắt tay với VPS", handshake, LIMITS.handshake),
      evidence("Gửi danh sách", g.export_age_seconds, LIMITS.export),
      evidence("Báo cáo", report, LIMITS.report),
      evidence("Agent xác nhận", g.ack_age_seconds, LIMITS.ack),
      {label: "Lỗi gửi liên tiếp", value: g.export_error_streak == null ? "Chưa có" : String(g.export_error_streak),
        state: g.export_error_streak == null ? "unknown" : g.export_error_streak >= LIMITS.streak ? "old" : "ok"}]};
  });

  if (controllerFresh) {
    const allSilent = gateways.length > 1 && gateways.every(g => g.silent);
    if (allSilent) add({id: "all-gateways", severity: "critical", title: "Mọi gateway cùng mất liên lạc",
      detail: gateways.some(g => g.handshake != null && g.handshake <= LIMITS.handshake)
        ? "WireGuard vẫn bắt tay được, nên nghi ngờ cổng nhận kết nối của Controller trước."
        : "Nghi ngờ mạng hoặc WireGuard trên VPS trước khi kiểm tra từng máy.",
      evidence: gateways.map(g => ({label: name(g.wg_ip), value: formatAge(g.lastSeen), state: "old"}))});
    for (const g of gateways) {
      const base = {evidence: g.evidence, action: {type: "peer", ip: g.wg_ip, label: "Mở chi tiết"}};
      const label = name(g.wg_ip);
      if (g.silent) {
        if (allSilent) continue;
        const up = g.handshake != null && g.handshake <= LIMITS.handshake;
        add({...base, id: "silent:" + g.wg_ip, severity: "critical",
          title: `${label} ngừng liên lạc từ ${formatAge(g.lastSeen)}`,
          detail: up ? "WireGuard vẫn bắt tay được, nên đường truyền còn hoạt động. Kiểm tra agent trên máy này trước."
            : g.handshake == null ? "Chưa đọc được lần bắt tay. Kiểm tra máy còn mở và agent còn chạy."
            : "Lần bắt tay cũng đã cũ. Máy có thể đã tắt, mất mạng hoặc tắt WireGuard."});
      } else if (g.lastSeen == null) {
        add({...base, id: "never:" + g.wg_ip, severity: "info", title: `${label} chưa có tín hiệu agent`,
          detail: "Chưa ghi nhận lần lấy cấu hình hoặc báo cáo nào. Kiểm tra agent đã được cài và chạy chưa."});
      } else if (g.export_error_streak != null && g.export_error_streak >= LIMITS.streak) {
        add({...base, id: "errors:" + g.wg_ip, severity: "warning",
          title: `${label} lấy cấu hình lỗi ${g.export_error_streak} lần liên tiếp`,
          detail: "Agent còn liên lạc nhưng Controller từ chối hoặc xử lý lỗi. Xem log agent và log Controller."});
      } else if (g.export_age_seconds != null && g.export_age_seconds > LIMITS.export) {
        add({...base, id: "export:" + g.wg_ip, severity: "warning", title: `${label} chưa lấy cấu hình mới`,
          detail: "Agent còn gửi tín hiệu nhưng không lấy cấu hình. Kiểm tra sync có đang tạm dừng không."});
      } else if (g.ack_age_seconds != null && g.ack_age_seconds > LIMITS.ack) {
        add({...base, id: "ack:" + g.wg_ip, severity: "warning", title: `${label} chưa xác nhận đồng bộ xong`,
          detail: "Agent đã lấy cấu hình nhưng lâu chưa báo áp dụng thành công. Xem log agent."});
      }
    }
  }

  for (const gateway of new Set(customRoutes.map(r => r.gateway))) {
    const rows = customRoutes.filter(r => r.gateway === gateway);
    add({id: "routes:" + gateway, severity: "critical", title: `${name(gateway)} có AllowedIPs chưa được hỗ trợ`,
      detail: "Agent của gateway này chỉ nhận /32. CIDR bổ sung làm hỏng toàn bộ lần đồng bộ của máy. Hãy xóa các CIDR thừa.",
      evidence: rows.map(r => ({label: name(r.peer), value: r.allowed_ips, state: "old"})),
      action: {type: "peer", ip: rows[0].peer, label: "Sửa AllowedIPs"}});
  }

  // The gateway runs something other than what is configured here.
  const mismatches = health.route_mismatches || [];
  for (const gateway of new Set(mismatches.map(m => m.gateway))) {
    const rows = mismatches.filter(m => m.gateway === gateway);
    add({id: "mismatch:" + gateway, severity: "warning", title: `${name(gateway)} đang dùng AllowedIPs khác cấu hình`,
      detail: "Quá 60 giây sau khi lưu mà gateway vẫn báo giá trị khác. Kiểm tra sync có tạm dừng hoặc báo lỗi không.",
      evidence: rows.map(r => ({label: name(r.peer), state: "old",
        value: `Cấu hình: ${r.configured.split(",").join(", ")} · Thực tế: ${r.reported.split(",").join(", ")}`})),
      action: {type: "peer", ip: rows[0].peer, label: "Mở chi tiết"}});
  }

  // Granted here, but a fresh gateway report does not contain the peer yet.
  for (const g of gateways) {
    if (g.peer_report_age_seconds == null || g.peer_report_age_seconds > 10) continue;
    const waiting = Object.entries(health.peer_presence || {})
      .filter(([, p]) => p.gateways.includes(g.wg_ip) && !(g.wg_ip in (p.gateway_states || {}))).map(([ip]) => ip);
    if (waiting.length) add({id: "waiting:" + g.wg_ip, severity: "info",
      title: `${waiting.length} thiết bị chờ ${name(g.wg_ip)} áp dụng`,
      detail: "Quyền đã lưu nhưng thiết bị chưa xuất hiện trong báo cáo của gateway. Thường tự hết ở lần đồng bộ tiếp theo.",
      evidence: waiting.map(ip => ({label: name(ip), value: "Chưa có trong báo cáo", state: "unknown"})),
      action: {type: "peer", ip: g.wg_ip, label: "Mở chi tiết"}});
  }
  const order = {critical: 0, warning: 1, info: 2};
  return issues.sort((a, b) => order[a.severity] - order[b.severity]);
}

const dotted = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join(".");

function parseCidr(text) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(text);
  if (!match) return {error: `"${text}" không phải CIDR IPv4, ví dụ đúng: 192.168.1.0/24`};
  const octets = match.slice(1, 5), prefix = match[5] === undefined ? 32 : Number(match[5]);
  if (octets.some(o => Number(o) > 255 || (o.length > 1 && o[0] === "0")) || prefix > 32)
    return {error: `"${text}" có số ngoài phạm vi IPv4`};
  const address = octets.reduce((n, o) => n * 256 + Number(o), 0);
  const size = 2 ** (32 - prefix), start = address - address % size;
  if (start !== address) return {error: `"${text}" chưa đúng địa chỉ mạng. Dùng ${dotted(start)}/${prefix}?`};
  return {start, end: start + size - 1, text: `${dotted(start)}/${prefix}`};
}

// others: [{peer, allowed_ips}] with effective permission on the same gateway.
function checkAllowedIps(value, peer, others = [], hostOnly = false, name = ip => ip) {
  const parts = value.split(",").map(p => p.trim()).filter(Boolean);
  const networks = [];
  for (const part of [peer + "/32", ...parts]) {
    const network = parseCidr(part);
    if (network.error) return {level: "error", message: network.error};
    if (!networks.some(n => n.text === network.text)) networks.push(network);
  }
  // A range with the device itself in it is the VPN network: that belongs in the configuration of the device, not on the gateway.
  const self = networks[0], whole = networks.find(n => n.end - n.start < 2 ** 24 && n.end > n.start && n.start <= self.start && self.start <= n.end);
  if (whole) return {level: "error", message: `${whole.text} là cả mạng VPN, có IP của chính thiết bị và của máy khác. Ô này chỉ nhận dải nằm SAU thiết bị. Muốn thiết bị đi tới dải nào qua VPN thì bấm Sửa ở thiết bị đó.`};
  if (networks.length > 32) return {level: "error", message: "Tối đa 32 CIDR, tính cả địa chỉ của peer"};
  for (const other of others) {
    if (other.peer === peer) continue;
    for (const text of other.allowed_ips.split(",")) {
      const taken = parseCidr(text.trim());
      if (taken.error) continue;
      const hit = networks.find(n => n.start <= taken.end && taken.start <= n.end);
      if (hit) return {level: "error", message: `${hit.text} trùng với ${taken.text} của ${name(other.peer)}`};
    }
  }
  if (hostOnly && networks.length > 1) return {level: "warning", routes: networks.map(n => n.text).join(","),
    message: "Agent của gateway này chỉ nhận /32. Lưu CIDR bổ sung sẽ làm hỏng toàn bộ lần đồng bộ của máy."};
  const extra = networks.length - 1;
  return {level: "ok", routes: networks.map(n => n.text).join(","), message: extra ? `Hợp lệ: ${extra} CIDR bổ sung` : "Hợp lệ: chỉ địa chỉ của peer"};
}

if (typeof module !== "undefined") module.exports = {diagnose, checkAllowedIps, formatAge, parseCidr};
