"use strict";
(() => {
  const badge = document.getElementById("navEnroll"), banner = document.getElementById("enrollBanner");
  async function look() {
    if (document.hidden) return;
    try {
      const r = await fetch("/controller/api/requests"); if (!r.ok) return;
      const data = await r.json(), waiting = data.requests.length + data.help.length, changed = data.changed.length;
      badge.textContent = waiting + changed || ""; banner.hidden = !(waiting + changed) && !data.move && !data.leaving; banner.href = "/controller/settings#" + (data.move || data.leaving ? "system" : "agents");
      banner.textContent = [data.move && "VPS mới đang xin nhận chuyển Controller", data.leaving && "Controller đang chuyển sang VPS mới, trang này không cho sửa nữa", waiting && `${waiting} agent đang chờ phê duyệt`, changed && `${changed} peer đã đổi public key`].filter(Boolean).join(" · ") + ". Bấm để xem.";
    } catch { /* The page itself reports a lost connection. */ }
  }
  look(); setInterval(look, 5000); document.addEventListener("visibilitychange", look);
})();
