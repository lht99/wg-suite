"use strict";
// Instructions, quick check and description. One page for the VPS, the NAS and Windows; after signing in it shows
// the real addresses and ports of this installation.
(() => {
  const guideApi = document.currentScript?.dataset.api || "/api/guide";
  const $ = id => document.getElementById(id);
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  // Text with **bold** and `code`; never read as HTML.
  function rich(tag, text, cls) {
    const n = el(tag, undefined, cls);
    for (const part of text.split(/(\*\*[^*]+\*\*|`[^`]+`)/)) n.append(part.startsWith("**") ? el("b", part.slice(2, -2)) : part.startsWith("`") ? el("code", part.slice(1, -1)) : part);
    return n;
  }
  const p = text => rich("p", text), note = text => rich("p", text, "note"), warn = text => rich("p", text, "warn"), h = text => el("h3", text);
  const link = (text, url) => { const a = el("a", text); a.href = url; a.target = "_blank"; a.rel = "noopener"; return a; };
  const lilink = (prefix, text, url) => { const li = el("li"); li.append(prefix, link(text, url)); return li; };
  const list = (tag, items, cls) => { const n = el(tag, undefined, cls); n.append(...items.map(i => typeof i === "string" ? rich("li", i) : i)); return n; };
  const steps = (...items) => list("ol", items), points = (...items) => list("ul", items);
  function cmd(text) {
    const row = el("div", undefined, "copy"), pre = el("pre", text), b = el("button", "Sao chép"); b.type = "button";
    b.onclick = async () => { try { await navigator.clipboard.writeText(text); b.textContent = "Đã chép"; } catch { getSelection().selectAllChildren(pre); b.textContent = "Nhấn Ctrl+C"; } setTimeout(() => b.textContent = "Sao chép", 1800); };
    row.append(pre, b); return row;
  }
  function table(heads, rows) {
    const box = el("div", undefined, "scroll"), t = el("table"), tr = cells => { const r = el("tr"); r.append(...cells); return r; };
    t.append(tr(heads.map(x => el("th", x))), ...rows.map(r => tr(r.map(x => rich("td", x))))); box.append(t); return box;
  }

  let data = {}, role = "", shown = "";
  const NAMES = {controller: "VPS", nas: "NAS", windows: "Windows"};
  const hostOf = endpoint => (endpoint || "").replace(/:\d+$/, ""), portOf = endpoint => (endpoint || "").match(/:(\d+)$/)?.[1];
  const maskOf = network => { const bits = +(network || "").split("/")[1] || 24, all = bits ? (0xffffffff << (32 - bits)) >>> 0 : 0; return [24, 16, 8, 0].map(s => all >>> s & 255).join("."); };
  /** Values of this installation; a readable stand-in where this machine does not know them. */
  function values() {
    if (data.role === "controller") return data.signed ? {
      vps: data.controller.host, sync: data.controller.port, udp: data.wireguard.udp_port || 51820, network: data.wireguard.network, inside: data.wireguard.address,
      name: data.wireguard.interface, web: data.web.port, known: true} : {vps: "IP-VPS", sync: 9555, udp: 51820, network: "10.66.0.0/24", inside: "10.66.0.1", name: "wgs0", web: data.web?.port || null};
    const i = (data.interfaces || []).find(x => x.own && x.port) || (data.interfaces || []).find(x => x.port) || (data.interfaces || []).find(x => x.own);
    const v = {vps: hostOf(i?.vps) || "IP-VPS", sync: portOf(i?.controller) || 9555, udp: portOf(i?.vps) || 51820, network: i?.network || "10.66.0.0/24", inside: hostOf(i?.controller) && hostOf(i.controller) !== hostOf(i.vps) ? hostOf(i.controller) : "IP VPN của VPS",
      name: i?.interface || "wgs0", web: data.web?.port || null, known: !!i, lan: data.web?.host, mine: i?.addresses?.[0], listen: i?.listen_port, own: !!i?.own};
    return v;
  }
  const FIND_CODE = port => `for c in $(sudo docker ps -q); do sudo docker logs $c 2>&1; done | grep -Eo "http://.*:${port ?? "[0-9]+"}(/agent)?/#ma=[0-9]*" | tail -1`;

  function pathSection(v) {
    const box = (title, ...lines) => { const li = el("li"); li.append(el("b", title), ...lines.filter(Boolean).map(x => el("small", x))); return li; };
    const machines = (data.machines || []).map(m => box(m.label || (m.machine || "Agent") + " chưa đặt tên", m.wg_ip, m.machine && "máy " + m.machine, m.endpoint ? "VPS thấy ở " + m.endpoint : "chưa bắt tay với VPS gần đây"));
    return ["Đường mạng", "path", [
      p(v.known ? "Đây là số liệu của hệ thống bạn đang chạy." : data.signed ? "Máy này chưa kết nối Controller nên các số dưới đây là ví dụ." : "Các số dưới đây là ví dụ. Đăng nhập rồi mở lại trang này để thấy số thật."),
      list("ul", [box("Thiết bị", "Điện thoại, máy tính", "Không cần mở port"), box("VPS · Controller", v.vps, `Trong VPN: ${v.inside}`, `UDP ${v.udp} · TCP ${v.sync}`),
        ...(machines.length ? machines : [box("NAS hoặc Windows · Agent", v.mine ? `Trong VPN: ${v.mine}` : "Trong VPN: được cấp khi duyệt", v.listen ? `UDP ${v.listen}` : "", "Tự gọi tới VPS")])], "path"),
      table(["Đường đi", "Giao thức", "Mở ở đâu"], [
        ["Thiết bị, NAS → VPS", `**UDP ${v.udp}** (WireGuard)`, "Tường lửa của VPS **và** bảng điều khiển của nhà cung cấp VPS"],
        ["Agent → Controller", `**TCP ${v.sync}** (đồng bộ)`, `Như trên. Cần cho lần xin tham gia đầu tiên; máy đã tham gia bằng interface do agent tạo thì đi trong tunnel tới ${v.inside}`],
        ["Thiết bị ⇄ NAS", v.listen ? `UDP ${v.listen}` : "UDP của interface trên NAS", "Thường không phải mở. Chỉ chuyển tiếp trên router khi hai bên không tự nối thẳng được"],
        ["Thiết bị → LAN, Internet qua NAS", `Nguồn ${v.network}`, "Tường lửa của NAS phải cho phép dải này"],
        ["Bạn → web VPS", `TCP ${v.web || "chưa biết"}`, "Không mở. Vào bằng SSH tunnel hoặc Cloudflare Tunnel"]])]];
  }

  // The same on every side; the number differs.
  const addressPart = number => [number + ". Đổi IP, đổi port", "address", [
    p("Mọi máy đổi IP từ **Controller**: mục **Thiết bị** → **Đổi IP** ở dòng của máy đó, hoặc trong **Khác**. Quyền và tên được giữ, IP mới phải còn trống trong dải VPN."),
    table(["Máy", "Sau khi đổi IP"], [
      ["NAS, gateway Windows", "Agent tự đổi, nếu interface do agent tạo. Xem kết quả ở mục **Gateway**"],
      ["Laptop Windows chế độ client", "Tự đổi theo, có thể mất khoảng 10 giây"],
      ["Điện thoại, máy dùng QR hoặc file", "Mất kết nối cho tới khi **quét lại QR** hoặc tải lại config"],
      ["Thiết bị không lưu config trên VPS", "Tự sửa dòng `Address` trên thiết bị đó"]]),
    p("Gateway đổi IP thì điện thoại nên quét lại QR. Bắt buộc quét lại nếu DNS của nó là IP cũ của gateway."),
    p("**Đổi port UDP của gateway**: mục **Gateway** → **Đổi port UDP**. Router có chuyển tiếp port cũ thì phải sửa cả ở router."),
    p("**Port UDP của thiết bị**: khi thêm hoặc sửa thiết bị, mở phần Tùy chọn. Để trống thì ứng dụng WireGuard tự chọn."),
    note("Đổi IP hoặc port mà agent không liên lạc được với Controller thì sau khoảng 2 phút nó tự quay về giá trị cũ, và mục Gateway ghi lý do. Lần đầu nên làm khi bạn đang ở cùng mạng với máy đó.")]];
  const relayPart = number => [number + ". Cho các máy tới được nhau", "relay", [
    p("Ví dụ mở Remote Desktop từ laptop sang PC. Hai máy nối thẳng được thì không cần bật gì. Không nối thẳng được thì cho đi vòng qua một máy ở giữa:"),
    table(["Bật ở", "Đường đi", "Khi nào dùng"], [
      ["Controller: **Cài đặt** → **Interface WireGuard**", "Vòng qua VPS", "Dễ nhất, máy nào vào được VPS là tới được nhau. Tốc độ theo đường truyền của VPS"],
      ["Agent trên NAS: trang **Tất cả interface**", "Vòng qua NAS", "NAS có mạng nhanh hơn VPS. Sau đó sửa thiết bị, chọn **Tới các máy khác trong VPN cũng qua gateway này**"]]),
    p("Gateway Windows không làm trung gian được nên không có nút này. Trên laptop Windows chế độ client có nút **Cho máy khác vào**: nó chỉ mở tường lửa của chính laptop đó cho dải VPN."),
    note("Đi vòng qua máy nào thì máy được gọi thấy IP của máy đó, không thấy IP của máy gọi. Vì vậy quyền theo từng gateway không áp dụng cho đường qua VPS.")]];
  const DOCKER_RESET = "sudo docker exec TEN python /app/common/reset_password.py";
  const accountPart = (number, where, reset = DOCKER_RESET) => [number + ". Tài khoản và mật khẩu", "account", [points(
    `**Đổi mật khẩu**: ${where}. Đổi xong, các trình duyệt khác phải đăng nhập lại.`, "Controller và từng agent có tài khoản riêng, đổi ở một nơi không ảnh hưởng nơi khác.",
    "Phiên đăng nhập hết hạn sau 12 giờ. Dùng máy chung thì bấm **Đăng xuất**.", "Sai mật khẩu 5 lần thì địa chỉ đó bị khóa một phút."),
    h("Quên mật khẩu"), p(reset === DOCKER_RESET ? "Đăng nhập SSH vào máy đó, chạy lệnh này, thay TEN bằng tên container (xem bằng `sudo docker ps`):" : "Mở PowerShell bằng **Run as administrator** rồi chạy:"), cmd(reset),
    p("Lệnh in ra mật khẩu mới, đồng thời tắt đăng nhập hai lớp. Thiết bị, khóa và cài đặt được giữ nguyên. Đăng nhập xong hãy đổi mật khẩu."),
    ...(role === "controller" ? [h("Đăng nhập hai lớp"), p("Cài đặt → Tài khoản → **Bật đăng nhập hai lớp**, quét mã bằng ứng dụng xác thực trên điện thoại (Google Authenticator, Microsoft Authenticator, Aegis…). Từ đó, đăng nhập cần cả mật khẩu và mã 6 số. Nên bật khi trang mở ra Internet.")] : [h("Đăng nhập hai lớp (OTP)"), p("Không bắt buộc, mặc định tắt. Trang **Tất cả interface** → **Tài khoản** → **Đăng nhập hai lớp**: nhập mật khẩu, quét QR, nhập mã 6 số. Tắt cũng ở đó. Controller có thể bắt buộc cho mọi agent."), h("Nhờ Controller"), p("Ở trang đăng nhập, mở **Quên mật khẩu hoặc mất điện thoại?** và gửi yêu cầu. Trên Controller, so mã rồi duyệt: mật khẩu mới hiện ở đó.")]),
    warn("Đừng xóa thư mục dữ liệu để làm lại tài khoản: khóa và danh sách thiết bị cũng mất theo.")]];
  const eventsPart = number => [number + ". Xem nhật ký", "events", [points("**Sự kiện đáng chú ý** ở Tổng quan: tối đa 5 dòng mới nhất, gồm lỗi, thêm hoặc gỡ thiết bị và thao tác của bạn. Trống nghĩa là không có gì cần xử lý.", "**Nhật ký đầy đủ** ngay bên dưới: bấm để mở 100 dòng gần nhất, kể cả các dòng lặp lại hằng ngày.", "**Thời hạn**: tab Cài đặt của interface, mục Nhật ký. Giữ 7 ngày, 30 ngày hoặc 6 tháng, hoặc xóa ngay.")]];
  // What there is and where to click, one line each.
  const FEATURES = {
    controller: [["Thêm điện thoại, máy tính", "**Thiết bị** → **Thêm thiết bị**, quét QR"], ["Sửa, đổi IP, tạm khóa, chia sẻ link", "**Thiết bị** → nút trên dòng của máy, hoặc **Khác**"], ["Cho một dải mạng đi qua một máy", "**Thiết bị** → **Quyền** ở máy có dải đó, sửa AllowedIPs. Dòng bên dưới ghi agent đã áp dụng hay đã có rule thủ công"],
      ["Thêm NAS hoặc máy Windows", "Gửi yêu cầu từ agent, rồi **Gateway** → **Chờ duyệt**"], ["Bật máy tính đang tắt (WoL)", "**Thiết bị** → **Bật máy (WoL)** ở dòng của gateway, chọn máy"], ["Chẩn đoán, lưu lượng, hạn dùng", "**Thiết bị** → **Khác**"],
      ["Agent quên mật khẩu, mất điện thoại", "**Thiết bị** → **Khác** → **Mật khẩu, OTP agent**. Agent tự gửi yêu cầu thì duyệt ở **Gateway** → **Chờ duyệt**"], ["Bắt buộc hoặc tắt OTP trên mọi agent", "**Gateway** → **Đăng nhập hai lớp trên agent**"], ["Sao lưu và khôi phục agent", "**Gateway** → **Sao lưu agent**"],
      ["Sao lưu, chuyển VPS", "**Cài đặt** → **Sao lưu và chuyển VPS**"], ["OTP và mật khẩu của trang này", "**Cài đặt** → **Tài khoản**"], ["Khóa riêng cho từng gateway, nhật ký, bản mới", "**Cài đặt**"]],
    agent: [["Xem trạng thái và nhật ký", "**Tổng quan** của interface"], ["Cho một dải mạng đi qua một máy, không cần Controller", "Tab **Cài đặt** → **Route thủ công**"], ["Đổi port, keepalive, địa chỉ VPS", "Trang **Tất cả interface** → **Port, keepalive và địa chỉ VPS**"], ["Bật, tắt OTP; đổi mật khẩu", "Trang **Tất cả interface** → **Tài khoản**"],
      ["Quên mật khẩu, mất điện thoại", "Trang đăng nhập → **Quên mật khẩu hoặc mất điện thoại?** → **Gửi yêu cầu hỗ trợ**"], ["Thay máy hỏng bằng máy mới", "Máy mới: **Tạo interface mới**, gửi yêu cầu. Trên Controller chọn bản sao lưu của máy cũ lúc duyệt"], ["Dùng Controller khác", "Tab **Cài đặt** → **Đổi Controller**"]]};
  const featurePart = side => ["Tính năng và cách dùng", "features", [table(["Muốn", "Bấm ở đâu"], FEATURES[side])]];
  const manualPart = number => [number + ". Route thủ công", "manual", [
    p("Ví dụ muốn vào `11.11.11.11` nằm sau NAS mà không cần sửa trên Controller:"), steps("Mở tab **Cài đặt** của interface, mục **Route thủ công**.", "Nhập `11.11.11.11` hoặc cả dải `11.11.11.0/24`, chọn máy mà dải đi qua, bấm **Thêm**.", "Dòng bên dưới ghi **Đang dùng** là xong. Muốn bỏ thì bấm **Xóa**."),
    points("Route có hiệu lực ngay, cả khi mất kết nối tới VPS, và chỉ lưu trên máy này.", "Controller giao cùng dải cho máy khác: route thủ công được giữ, Controller hiện **đã có rule thủ công**.", "Không đặt được dải trùng với mạng LAN của chính máy này, mạng VPN, hoặc địa chỉ công khai của một máy trong VPN."),
    note("Máy được chọn phải tới được dải đó. Ở máy chỉ làm client, dải mạng được chọn trên Controller: **Thiết bị** → **Sửa**.")]];
  const GUIDES = {
    controller: v => [featurePart("controller"),
      ["Chẩn đoán route", "route-diagnostics", [
        p("Mở **Chẩn đoán route** trên Controller. Chọn máy nguồn rồi bấm **Đo máy nguồn**. Máy đo các đích được cấp quyền trong dải VPN của Controller và hai đích Internet 1.1.1.1, 8.8.8.8. Chỉ agent đã báo hỗ trợ Ping mới nhận việc."),
        p("Chọn máy nguồn, nhập IP VPN được phép hoặc IP công khai rồi bấm **Trace**. Dấu * là chặng không trả lời. Trace chạy riêng tối đa 20 chặng."),
        p("Mở **Thiết bị** để xem IP công khai mới nhất và thời gian bắt tay. Gateway đo Ping từng thiết bị mỗi 10 giây. Khi rời tab, trang ngừng yêu cầu đo mới."),
        p("Máy nguồn đo tối đa 12 đích song song. Khi **Đang ping**, số ms là phản hồi đầu tiên. Sau 4 lần thử, cạnh hiện trung bình hoặc 100% nếu không nhận được gói nào."),
        p("Chấm sáng chỉ xuất hiện khi có việc đo đang chạy. Nếu đường trực tiếp mất ít nhất nửa số gói, Controller đo thêm chặng của mình. Tổng hai chặng là ước tính."),
        p("Sơ đồ hiện Ping trung bình hoặc mất gói trên từng cạnh. Xanh là tốt, vàng là chậm hoặc chưa rõ, đỏ là mất gói nhiều. Bấm cạnh để xem đường trực tiếp và đường qua Controller."),
        p("Nút ra Internet được suy ra từ route đã đo trong cùng vòng. Khi thiếu dữ liệu, trang hiện **Chưa xác định**."),
        p("Phần **Đường đồng bộ và nhật ký kết nối** cho biết đường tới Controller, lần thành công và lúc mất hoặc nối lại. Độ trễ sync là thời gian mở kết nối tới chặng đầu."),
        p("Khi cả hai đường tới Controller lỗi, agent có thể chuyển khung đã mã hóa qua node VPN được cấp quyền. Node cần có khóa riêng và trang web sẵn có truy cập được qua VPN. Trang chỉ nghe localhost không làm relay."),
        note("Kết quả không trả lời có thể do ICMP bị chặn. Đường qua Controller có thể là ước lượng từ hai phép đo; bấm cạnh để xem chi tiết.")]],
      ["1. Lấy mã cài đặt", "code", [
        p("Lần đầu mở web, trang hỏi mã 8 số. Mã nằm trong log của container, để chứng minh bạn là chủ máy."),
        h("Cách 1: dòng lệnh"), p("Đăng nhập SSH vào VPS rồi dán lệnh này. Kết quả là đường link, 8 số cuối là mã."), cmd(FIND_CODE(v.web)),
        h("Cách 2: Portainer"), p("**Containers** → tên container → **Logs** → tìm dòng `MÃ CÀI ĐẶT`. Có nhiều dòng thì dùng dòng cuối."),
        note("Mã được in lại mỗi 5 phút và mất hiệu lực khi tạo xong tài khoản. Không thấy mã nghĩa là máy đã có tài khoản: hãy đăng nhập.")]],
      ["2. Mở trang web của VPS", "web", [
        p("Trang web mặc định chỉ nghe bên trong VPS (127.0.0.1), không lộ ra Internet."),
        h("Qua SSH tunnel"), p("Chạy trên máy tính của bạn, thay USER bằng tài khoản SSH, rồi giữ cửa sổ đó mở:"), cmd(v.web ? `ssh -L ${v.web}:127.0.0.1:${v.web} USER@${v.vps}` : "Chưa biết cổng web: đăng nhập rồi mở lại Hướng dẫn."), p("Sau đó mở:"), cmd(v.web ? `http://127.0.0.1:${v.web}` : "Chưa biết cổng web"),
        h("Qua Cloudflare Tunnel"), steps(v.web ? `Trong Cloudflare Zero Trust, tạo Public Hostname trỏ về \`http://127.0.0.1:${v.web}\`.` : "Chưa có dữ liệu cổng web; đăng nhập rồi mở lại Hướng dẫn.", "Với agent, giữ `WEB_BIND=127.0.0.1`, thêm hostname vào `WEB_HOSTS` và dùng upstream loopback. Nếu bind IP LAN, phải thêm địa chỉ cloudflared vào `WEB_TRUSTED_PROXIES`; nếu không POST sẽ bị chặn.", "Nên bật Cloudflare Access để chỉ bạn vào được.")]],
      ["3. Mở port trên VPS", "firewall", [
        p(`Có **hai lớp** tường lửa. Thiếu một lớp là không kết nối được. Cần mở **UDP ${v.udp}** và **TCP ${v.sync}**.`),
        h("Lớp 1: nhà cung cấp VPS"), p("Mở trang quản lý VPS, thêm hai quy tắc chiều vào (Inbound hoặc Ingress), nguồn `0.0.0.0/0`:"),
        table(["Giao thức", "Port", "Dùng cho"], [["UDP", String(v.udp), "WireGuard"], ["TCP", String(v.sync), "Agent xin tham gia và đồng bộ"]]),
        points("**Oracle Cloud**: Networking → Virtual Cloud Networks → VCN của máy → Security Lists hoặc Network Security Group → Add Ingress Rules.", "**AWS**: EC2 → Security Groups → Edit inbound rules.", "**Google Cloud**: VPC network → Firewall → Create firewall rule.", "**Nơi khác**: tìm mục Firewall hoặc Security Group của máy."),
        h("Lớp 2: tường lửa trong VPS"), ...(data.firewall ? [p(data.firewall.note), ...data.firewall.commands.map(cmd)] : [p("Đăng nhập để trang nhận ra loại tường lửa và đưa đúng lệnh. Ví dụ với ufw:"), cmd(`sudo ufw allow ${v.udp}/udp`), cmd(`sudo ufw allow ${v.sync}/tcp`)]),
        h("Kiểm tra port TCP từ bên ngoài"), p("Trên Windows, mở PowerShell. `TcpTestSucceeded : True` là đã mở:"), cmd(`Test-NetConnection ${v.vps} -Port ${v.sync}`),
        h("Kiểm tra port UDP"), p("UDP không có câu trả lời để thử từ xa. Chạy lệnh này trên VPS rồi bật WireGuard trên điện thoại. Có dòng hiện ra là gói tin đã tới VPS:"), cmd(`sudo timeout 20 tcpdump -ni any udp port ${v.udp}`),
        note("Không có dòng nào: port UDP đang bị chặn ở một trong hai lớp trên. Có dòng mà không bắt tay: xem mục Lỗi thường gặp.")]],
      ["4. Bật chuyển tiếp gói tin", "forward", [p("VPS phải chuyển tiếp gói tin thì các máy trong VPN mới tới được nhau và ra Internet qua VPS. Kiểm tra, kết quả phải là 1:"), cmd("cat /proc/sys/net/ipv4/ip_forward"), p("Nếu là 0, bật và giữ sau khi khởi động lại:"), cmd("echo net.ipv4.ip_forward=1 | sudo tee /etc/sysctl.d/99-wg-suite.conf && sudo sysctl --system"),
        p("Rule forward và NAT của interface do trang này tạo được thêm tự động và tự tạo lại khi bị mất.")]],
      ["5. Kết nối NAS hoặc máy Windows", "join", [
        steps("Với Windows: bấm **Gateway** → **Tạo gói Windows**, chép sang máy đó, giải nén và chạy `Install.cmd` bằng quyền Administrator.", "Trên NAS hoặc Windows, mở trang agent, chọn **Tạo interface mới**.", `Nhập \`${v.vps}\`, port \`${v.sync}\`, bấm **Gửi yêu cầu tới VPS**. Agent hiện một mã 8 số.`, "Trên web VPS, vào mục **Gateway** → **Chờ duyệt**. Hai mã giống nhau thì đặt tên máy và duyệt.", "Agent tự tạo interface. Làm nốt bước kiểm tra trên trang agent, chọn điều khiển WireGuard rồi lưu.", "Quay lại mục **Gateway**: máy phải hiện **Đã kết nối** cùng phiên bản."),
        warn("Chỉ duyệt khi hai mã giống nhau. Mã khác là có máy khác đang xin vào.")]],
      ["6. Thêm điện thoại, máy tính", "device", [
        steps("Cài ứng dụng WireGuard trên thiết bị.", "Trên web VPS: **Thiết bị** → **Thêm thiết bị**.", "Chọn gateway để ra Internet, hoặc không đi Internet qua VPN.", "Quét QR bằng ứng dụng WireGuard, hoặc tải file config cho máy tính.", "Bật tunnel, xem **Thiết bị**: đèn VPS và đèn NAS sáng xanh là đã bắt tay."),
        table(["Muốn", "Dải mạng đi qua gateway"], [["Mọi Internet đi qua NAS", "`0.0.0.0/0`"], ["Chỉ vào mạng nhà", "Dải LAN của nhà, ví dụ `192.168.1.0/24`"]]),
        note("Sửa thiết bị hoặc duyệt thêm gateway thì phải quét lại QR trên thiết bị đó."),
        h("Nhà hay đổi IP, và dùng VPN khi ở nhà"),
        steps("Đăng ký một tên DDNS tự cập nhật theo IP public của nhà. Không cần chuyển tiếp port: gateway tự mở đường ra.", "Trên web VPS: **Gateway** → **Đặt DDNS**, nhập tên. QR và file config từ đó ghi tên này.", "Trên router, thêm bản ghi DNS nội bộ: tên DDNS trỏ về IP LAN của gateway. Khi đó ở nhà thiết bị nối thẳng trong LAN.", "Quét lại QR một lần. Khi về nhà hoặc ra ngoài, điện thoại tắt rồi bật lại VPN."),
        p("Nếu tên không khớp IP public thật, mã QR dùng IP đó và cửa sổ QR báo cho bạn."),
        p("Router không thêm được bản ghi DNS: ở cửa sổ QR, chọn **Dùng ở đâu** → **Trong nhà** rồi quét thành một tunnel thứ hai. Laptop Windows có agent thì tự đổi đường, không cần làm gì."),
        p("Có nhiều gateway thì mã QR dày, khó quét. Ở cửa sổ QR, mở **Chọn gateway cho mã QR này**, chỉ đánh dấu vài gateway cần dùng rồi bấm **Tạo lại mã QR**. Quyền của thiết bị không đổi."),
        h("Laptop Windows tự nhận thay đổi"), p("Muốn khỏi quét lại mỗi khi sửa, cài laptop ở chế độ client:"),
        steps("Mục **Gateway** → chọn loại gói chỉ làm client → **Tạo gói Windows**.", "Chạy `Install.cmd` trên laptop bằng quyền Administrator, mở trang agent, chọn **Chỉ làm client** rồi gửi yêu cầu.", "Trên web VPS so mã, chọn gateway và DNS rồi duyệt. Từ đó laptop tự đổi theo mỗi khi bạn sửa."), p("Bật **Tự chuyển Internet khi gateway chính không dùng được** và chọn các gateway dự phòng được phép. Client luôn ưu tiên gateway chính. Khi đường chính hỏng liên tiếp, client thử gateway dự phòng theo ping thấp nhất và kiểm tra Internet qua 1.1.1.1 hoặc 8.8.8.8. Nếu tất cả đều hỏng, client dùng VPS. Khi đường chính ổn định, client tự quay về. Thiết bị QR tĩnh không tự chuyển.")]],
      addressPart(7), relayPart(8), accountPart(9, "Cài đặt → Tài khoản"),
      ["10. Theo dõi và chăm sóc thiết bị", "watch", [
        p("Ở mục **Thiết bị**, bấm **Khác** trên dòng của máy:"),
        points("**Chẩn đoán**: kiểm tra từng chặng và nói máy đang vướng ở đâu.", "**Lưu lượng**: biểu đồ 30 ngày, gồm cả phần đi thẳng tới gateway.", "**Hạn dùng**: hết ngày đã chọn thì thiết bị tự bị tạm khóa. Đặt ngày mới là dùng lại được, không cần quét QR.", "Báo **hai máy dùng chung config**: tạo thêm một thiết bị và dùng QR riêng cho máy thứ hai."),
        h("Bật máy từ xa (WoL)"), steps("Bật Wake-on-LAN trong BIOS và trong card mạng của máy cần bật. Máy phải cắm dây mạng.", "Mục **Thiết bị**, ở dòng của gateway cùng mạng LAN, bấm **Bật máy (WoL)**. Lần đầu nhập tên và địa chỉ MAC.", "Chọn máy rồi bấm **Bật**."),
        note("“Đã gửi tín hiệu bật” nghĩa là gateway đã phát tín hiệu, không có nghĩa là máy đã khởi động: Wake-on-LAN không có trả lời.")]],
      ["11. Sao lưu, nâng cấp, chuyển VPS", "care", [
        points("**Tự sao lưu**: VPS tự tạo một bản mỗi ngày trong thư mục dữ liệu, mục `backups`, mặc định giữ 7 bản. Các bản này không có mật khẩu và mất theo nếu ổ đĩa VPS hỏng, nên thỉnh thoảng hãy bấm **Tải về**.", "**Nhật ký**: Cài đặt → Nhật ký, giữ 7 ngày, 30 ngày hoặc 6 tháng.", "**Sao lưu**: Cài đặt → Sao lưu và chuyển VPS. Dùng để khôi phục khi VPS hỏng. File có mật khẩu và chứa khóa, giữ ở nơi an toàn.", "**Sao lưu agent**: mỗi gateway tự gửi bản sao lưu lên đây, xem ở **Gateway** → **Sao lưu agent**. Khôi phục cài đặt cho agent đang chạy bằng một nút. Thay máy: gửi yêu cầu từ máy mới, chọn bản của máy cũ lúc duyệt; IP, khóa, port và route thủ công được giữ nên thiết bị không phải quét lại QR.", "**Nâng cấp**: Cài đặt → Phiên bản cho biết GitHub và Docker Hub có bản mới không. Có thì sửa số bản ở dòng `image` trong stack, bật Re-pull image rồi cập nhật. Giữ nguyên thư mục gắn vào `/state`. Nâng VPS trước, agent sau.", "**Nâng agent**: trang agent tự báo khi có bản mới. NAS sửa dòng `image` như VPS. Windows: bấm **Cập nhật** ở Tổng quan của agent.", "**Chuyển VPS**: xem mục riêng bên dưới.", "**Quản lý interface khác trên cùng VPS**: Cài đặt → Interface → **Ngừng quản lý interface này**. Tải bản sao lưu, gõ XOA; dữ liệu cũ bị xóa và trang quay về bước chọn interface.")]],
      ["12. Chuyển sang VPS khác", "move", [steps("VPS cũ: **Cài đặt** → **Sao lưu và chuyển VPS** → **Tạo mã chuyển**, sao chép mã.", "VPS mới: cài cùng bản, tạo tài khoản, ở trang cài dán mã rồi bấm **Đọc từ VPS cũ**. Không cần tải file.", "Địa chỉ và port đã điền sẵn, bấm **Nhận chuyển từ VPS cũ**. Trang hiện port nào còn đóng và cách mở.", "VPS cũ: so mã, bấm **Mã khớp, đồng ý chuyển**. VPS cũ kiểm tra địa chỉ, hai port và interface của VPS mới, hiện từng kết quả; còn mục ✗ thì chưa đồng ý được.", "VPS mới nhận dữ liệu mới nhất rồi chạy. NAS và Windows tự đổi địa chỉ; máy nào không nối được sẽ quay về VPS cũ và thử lại.", "Khi mọi máy đã sang, bấm **Kết thúc trên VPS này** ở VPS cũ.", "Muốn dùng VPS cũ vào việc khác: ở đó bấm **Xóa dữ liệu và quản lý interface khác**, gõ XOA. Interface và dữ liệu cũ bị xóa hẳn, trang quay về bước chọn interface có sẵn hoặc tạo mới."),
        points("Chuyển dở vì port chưa mở: mở port rồi bấm **Kiểm tra lại**. Muốn bỏ, bấm **Xóa trạng thái chuyển** trên từng VPS. VPS mới đã nhận dữ liệu mà lỗi: ở đó mở **Chuyển bị lỗi? Hủy và chuyển lại từ đầu**. Đã đồng ý mà VPS mới chưa chạy, bấm **Làm lại từ bước kiểm tra** trên VPS cũ, dùng lại được mã cũ.", "Điện thoại, máy tính phải quét lại QR nếu config ghi IP. Nếu ghi tên miền, trỏ DNS sang VPS mới rồi tắt bật lại tunnel."),
        warn("Đừng bật lại VPS cũ sau khi kết thúc: hai máy trùng khóa sẽ giành kết nối của nhau.")]],
      ["13. Lỗi thường gặp", "trouble", [table(["Hiện tượng", "Nguyên nhân thường gặp", "Cách xử lý"], [
        ["Thiết bị không bắt tay với VPS", `UDP ${v.udp} chưa mở, hoặc config có địa chỉ VPS cũ`, "Làm mục 3, rồi mở lại QR"],
        ["Agent báo không tới được Controller", `TCP ${v.sync} chưa mở`, "Mở ở cả hai lớp trong mục 3, thử bằng Test-NetConnection"],
        ["Có bắt tay với NAS nhưng không vào được mạng", "Tường lửa của NAS chặn dải VPN", `Cho phép \`${v.network}\` trên NAS`],
        ["Đèn VPS xanh, đèn NAS tắt", "Hai bên chưa nối thẳng được qua router", "Chuyển tiếp port UDP của NAS trên router, xem hướng dẫn NAS"],
        ["Nút Đổi IP của gateway bị mờ", "Agent chưa báo về, hoặc interface không do agent tạo", "Đọc lý do ngay dưới tên máy ở mục Gateway"],
        ["Gateway đổi IP rồi quay về IP cũ", "Agent không tới được Controller bằng IP mới", "Xem lý do ở mục Gateway, kiểm tra đồng bộ rồi thử lại"],
        ["Ở nhà bật VPN thì mất mạng, ra ngoài thì được", "Router không cho quay lại IP public của chính nó (hairpin NAT)", "Đặt DDNS cho gateway và thêm bản ghi DNS trên router, hoặc dùng QR trong nhà: xem mục thêm thiết bị"],
        ["Đổi IP hoặc sửa xong, điện thoại mất kết nối", "Điện thoại còn dùng config cũ", "Mở QR ở mục Thiết bị rồi quét lại"],
        ["Tên miền này chưa được cho phép", "Tên miền chưa có trong cài đặt", "Thêm vào `WEB_HOSTS` trong stack"],
        ["Trang hỏi mã cài đặt dù đã cài", "Stack đang gắn thư mục dữ liệu khác", "Đừng cài lại. Sửa dòng volume về thư mục cũ"]])]]],
    nas: v => [featurePart("agent"),
      ["1. Lấy mã cài đặt", "code", [
        p("Lần đầu mở web, trang hỏi mã 8 số nằm trong log của container."),
        h("Cách 1: dòng lệnh"), p("Bật SSH trong DSM (Bảng điều khiển → Thiết bị đầu cuối & SNMP), đăng nhập rồi dán lệnh này. 8 số cuối là mã."), cmd(FIND_CODE(data.role === "nas" ? data.web.port : null)),
        h("Cách 2: Portainer"), p("**Containers** → tên container → **Logs** → dòng `MÃ CÀI ĐẶT` cuối cùng."),
        h("Cách 3: Container Manager"), p("**Container** → chọn container → **Chi tiết** → **Nhật ký**. Nếu trống, xóa phần `logging:` trong compose rồi cập nhật lại, hoặc dùng cách 1.")]],
      ["2. Kết nối với VPS", "join", [
        p(`VPS phải mở sẵn TCP ${v.sync} và UDP ${v.udp}. Thử từ NAS, kết quả phải là MO:`), cmd(`timeout 5 bash -c '</dev/tcp/${v.vps}/${v.sync}' && echo MO || echo DONG`),
        steps("Trên trang agent, chọn **Tạo interface mới**.", `Nhập IP hoặc tên miền của VPS và port ${v.sync}, gửi yêu cầu.`, "Mở web VPS, mục **Gateway**, so mã rồi duyệt.", "Quay lại trang agent, bấm kiểm tra, chọn điều khiển WireGuard rồi lưu.", "**Tổng quan** phải hiện Controller và Đồng bộ là **Tốt**.")]],
      ["3. Mở tường lửa DSM", "firewall", [
        p(`Chỉ cần làm khi tường lửa của DSM đang bật. Nếu thiếu, thiết bị bắt tay được với NAS nhưng không vào được LAN, DNS và Internet.`),
        steps("Mở **Bảng điều khiển → Bảo mật → Tường lửa → Chỉnh sửa quy tắc**.", `Tạo quy tắc: cổng **Tất cả**, IP nguồn là mạng con \`${v.network.split("/")[0]}\`, mặt nạ \`${maskOf(v.network)}\`, hành động **Cho phép**.`,
          `Tạo quy tắc thứ hai: cổng tùy chỉnh, giao thức **UDP**, port đích \`${v.listen || "port UDP hiện ở trang agent"}\`, nguồn **Tất cả**, **Cho phép**.`, "Kéo cả hai lên **trên** quy tắc từ chối rồi lưu.", "Trên trang agent bấm **Quét lại**: cảnh báo tường lửa phải biến mất."),
        warn("Trước khi bật tường lửa DSM, chắc chắn đã có quy tắc cho phép mạng LAN của bạn, nếu không bạn có thể tự khóa mình khỏi NAS.")]],
      ["4. Router nhà: khi không nối thẳng được", "router", [
        p("Bình thường không phải làm gì: thiết bị và NAS tự mở đường qua router. Chỉ làm khi đèn VPS xanh mà đèn NAS vẫn tắt."),
        steps(`Trong router, thêm chuyển tiếp port (Port Forwarding): **UDP ${v.listen || "port UDP của interface"}** → IP LAN của NAS${v.lan && data.role === "nas" ? ` \`${v.lan}\`` : ""}, cùng số port.`, "Đặt IP LAN của NAS cố định trong router.", "Trong ứng dụng WireGuard trên thiết bị, sửa **Endpoint** của peer NAS thành IP công khai của nhà và port đó."),
        note("Nếu IP WAN trong router khác IP mà trang như whatismyip hiện ra, nhà mạng đang dùng chung IP (CGNAT). Chuyển tiếp port sẽ không có tác dụng; hãy xin nhà mạng cấp IP công khai.")]],
      ["5. Kiểm tra chuyển tiếp gói tin", "forward", [p("Trên NAS, kết quả phải là 1:"), cmd("cat /proc/sys/net/ipv4/ip_forward"), p("DSM thường tự bật khi có Docker. Rule forward và NAT của interface do agent tạo được thêm tự động.")]],
      manualPart(6), addressPart(7), relayPart(8), accountPart(9, "tab Cài đặt, mục Cài đặt chung"), eventsPart(10),
      ["11. Nâng cấp", "care", [points("Nâng VPS trước. **Tổng quan** của agent sẽ hiện có bản mới.", "Sửa số bản ở dòng `image` trong stack, bật Re-pull image rồi cập nhật.", "Giữ nguyên thư mục gắn vào `/state`: khóa và cài đặt nằm ở đó.", "Tunnel vẫn chạy trong lúc container dừng.")]],
      ["12. Lỗi thường gặp", "trouble", [table(["Hiện tượng", "Nguyên nhân thường gặp", "Cách xử lý"], [
        ["Controller: không kết nối được", `VPS chưa mở TCP ${v.sync}, hoặc tunnel tới VPS mất`, "Thử lệnh ở mục 2, xem Bắt tay với VPS ở Tổng quan"],
        ["Danh sách từ Controller trống", "VPS chưa cấp thiết bị nào cho máy này", "Trên VPS: Thiết bị → Quyền"],
        ["Có bắt tay, chỉ nhận được vài trăm byte", "Tường lửa DSM chặn dải VPN", "Làm mục 3"],
        ["Mở được IP, không mở được tên miền", "DNS của thiết bị không trả lời qua VPN", "Kiểm tra máy DNS cho phép dải VPN, hoặc đổi DNS sang 1.1.1.1"],
        ["VPS đổi IP", "Tunnel còn trỏ địa chỉ cũ", "Tab Cài đặt của agent → Port, keepalive và địa chỉ VPS"]])]]],
    windows: v => [featurePart("agent"),
      ["1. Cài và lấy mã", "code", [
        steps("Cài WireGuard từ wireguard.com và Python 64-bit từ python.org.", "Tải gói trên web VPS: **Gateway** → **Tạo gói Windows**. Giải nén cả file zip ra một thư mục.", "Bấm chuột phải `Install.cmd` → **Run as administrator**.", "Cửa sổ cài hiện đường link kèm mã. Bấm shortcut **WG Agent** trên desktop, hoặc chép link vào trình duyệt."),
        p("Lỡ đóng cửa sổ: mở PowerShell bằng quyền Administrator và chạy lệnh này; 8 số cuối là mã."), cmd('Select-String -Path "$env:ProgramData\\WG-Agent\\logs\\agent.log" -Pattern "#ma=" | Select-Object -Last 1 -ExpandProperty Line')]],
      ["2. Kết nối với VPS", "join", [
        p("Thử port đồng bộ của VPS trong PowerShell. `TcpTestSucceeded : True` là tới được:"), cmd(`Test-NetConnection ${v.vps} -Port ${v.sync}`),
        steps("Trên trang agent, chọn **Tạo interface mới**.", `Nhập IP hoặc tên miền của VPS và port ${v.sync}, gửi yêu cầu.`, "Mở web VPS, mục **Gateway**, so mã, đặt tên máy rồi duyệt.", "Quay lại trang agent, bấm kiểm tra, chọn điều khiển WireGuard rồi lưu.")]],
      ["3. Tường lửa Windows", "firewall", [
        p("Agent tự mở port UDP của interface và cho dải IP VPN đi vào máy, kiểm tra lại mỗi lần khởi động. Trang agent hiện trạng thái và lệnh mở tay. Xem quy tắc:"), cmd(`Get-NetFirewallRule -DisplayName "WG Agent *" | Format-Table DisplayName, Enabled, Direction, Action, Profile`),
        p("Không thấy quy tắc thì mở tay bằng PowerShell quyền Administrator:"), cmd(`New-NetFirewallRule -DisplayName "WG Agent ${v.name}" -Direction Inbound -Protocol UDP -LocalPort ${v.listen || 51820} -Action Allow -Profile Any`),
        ...(v.listen ? [] : [note("Thay 51820 bằng port UDP hiện ở trang agent.")]),
        h("Remote Desktop (RDP) tới máy này"), steps("Trên trang agent, mở tab **Cài đặt**, mục **Cài đặt chung** → **Remote Desktop (RDP)**. Máy chỉ làm client thì bấm **Cài đặt** ở đầu trang. Bấm **Bật RDP**.", "Đọc cảnh báo rồi bấm **Tôi hiểu, bật RDP**.", "Trên máy khác trong VPN, mở `mstsc`, nhập IP VPN của máy này, dùng tài khoản và mật khẩu Windows. Mã PIN không dùng được."), p("Agent chỉ mở tường lửa cho dải VPN. Tắt thì Windows trở lại như trước. Windows bản Home không dùng được. Hai máy không nối thẳng được với nhau thì bật chuyển tiếp ở VPS hoặc NAS."),
        warn("Máy cài thêm phần mềm diệt virus có tường lửa riêng thì phải mở port cả ở đó.")]],
      ["4. Chia sẻ mạng qua máy Windows", "forward", [p("Để thiết bị vào LAN và ra Internet qua máy này, agent bật chuyển tiếp và tạo NAT. Kiểm tra:"), cmd("Get-NetNat | Format-Table Name, InternalIPInterfaceAddressPrefix, Active"), p("Phải có một dòng `wg-agent-…` đang Active. Nếu lệnh báo không có, bật Hyper-V hoặc Containers trong Windows Features rồi khởi động lại máy."), note("Máy Windows ngủ (Sleep) thì thiết bị mất kết nối. Tắt Sleep trong cài đặt nguồn nếu dùng làm gateway.")]],
      ["5. Laptop chỉ dùng VPN (chế độ client)", "client", [
        p("Chọn cách này khi máy chỉ vào VPN, không có thiết bị nào đi qua nó."),
        steps("Trên trang agent, chọn **Chỉ làm client**, nhập địa chỉ VPS rồi gửi yêu cầu.", "Trên web VPS so mã, chọn gateway và DNS rồi duyệt."),
        points("Sửa máy này trên Controller thì nó tự đổi theo, không cần QR.", "Trang agent có nút bật, tắt và gỡ VPN.", "**Cho máy khác vào** mở tường lửa Windows của máy này cho dải VPN.", "**Remote Desktop (RDP)**: xem mục 3.", "Controller tạm khóa hoặc xóa máy này thì VPN tự tắt."),
        note("Trước bản 111, Controller nhận nhầm máy client thành gateway nên không vào được. Gặp vậy thì nâng VPS, xóa máy đó trên Controller rồi gửi lại yêu cầu.")]],
      manualPart(6), addressPart(7), relayPart(8), accountPart(9, "tab Cài đặt, mục Cài đặt chung", '& "$env:ProgramFiles\\WG Agent\\python\\python.exe" -X utf8 -B "$env:ProgramFiles\\WG Agent\\app\\reset_password.py"'), eventsPart(10),
      ["11. Nâng cấp và gỡ", "care", [points("**Nâng cấp**: khi VPS đã lên bản mới, bấm **Cập nhật** ở Tổng quan. Hoặc chạy `Install.cmd` của gói mới. Khóa và cài đặt được giữ.", "**Gỡ**: chạy `Uninstall.cmd` trong `C:\\Program Files\\WG Agent`. Thêm `-RemoveData` để xóa cả khóa.")]],
      ["12. Lỗi thường gặp", "trouble", [table(["Hiện tượng", "Nguyên nhân thường gặp", "Cách xử lý"], [
        ["Không mở được trang", "Agent chưa chạy", "Task Scheduler → WG-Agent → Run, rồi xem file log"],
        ["Không bắt tay được", "Port UDP bị chặn", "Làm mục 3"],
        ["Controller: không kết nối được", `VPS chưa mở TCP ${v.sync}, hoặc tunnel tới VPS mất`, "Thử lệnh ở mục 2"],
        ["Tới được máy này nhưng không ra Internet", "Chưa có NAT", "Làm mục 4"]]), p("Xem 50 dòng log cuối:"), cmd('Get-Content "$env:ProgramData\\WG-Agent\\logs\\agent.log" -Tail 50 -Encoding UTF8')]]]
  };

  function guide() {
    const v = values(), pick = el("div", undefined, "toc"), toc = el("div", undefined, "toc");
    pick.append(...Object.keys(NAMES).map(r => { const b = el("button", NAMES[r] + (r === data.role ? " (máy này)" : "")); b.setAttribute("aria-pressed", String(r === role)); b.onclick = () => { role = r; draw(true); }; return b; }));
    const parts = [pathSection(v), ...GUIDES[role](v)];
    const nodes = parts.map(([title, id, content]) => { const s = el("section"); s.id = "part-" + id; s.append(el("h2", title), ...content); return s; });
    toc.append(...parts.map(([title, id]) => { const b = el("button", title); b.onclick = () => $("part-" + id).scrollIntoView({behavior: "smooth"}); return b; }));
    return [pick, toc, ...nodes];
  }

  /** [state, name, text, part of the instructions] */
  function checks() {
    const rows = [], add = (state, name, text, part) => rows.push([state, name, text, part]);
    if (data.role === "controller") {
      const c = data.controller, w = data.wireguard;
      add(c.running, "Controller", c.running ? `Đang chạy, nghe TCP ${c.port}` : "Đang dừng. Xem log container", "trouble");
      add(!!w.udp_port, "Interface " + w.interface, w.udp_port ? `Đang chạy, UDP ${w.udp_port}` : "Không đọc được interface", "trouble");
      add(data.sync.ok || /^Chưa có peer/.test(data.sync.message || ""), "Đọc thiết bị", data.sync.ok ? `${data.sync.live} thiết bị` : data.sync.message, "trouble");
      add(w.forwarding, "Chuyển tiếp gói tin", w.forwarding ? "Đang bật" : w.forwarding === false ? "Đang tắt" : "Không đọc được", "forward");
      if (w.own) add(w.rules, "Rule forward và NAT", w.rules ? "Đủ" : w.rules === false ? "Đang thiếu, chương trình sẽ tự tạo lại" : "Không bật cho interface này, hoặc không đọc được", "forward");
      add(null, "Tường lửa", data.firewall.note + ` Trang này không biết nhà cung cấp VPS đã mở UDP ${w.udp_port} và TCP ${c.port} hay chưa.`, "firewall");
      for (const m of data.machines) add(!!m.endpoint, m.label || m.wg_ip, m.endpoint ? `Bắt tay trong 5 phút qua · bản ${m.version.replace("-win", "") || "chưa rõ"}` : "Chưa bắt tay với VPS trong 5 phút qua", "join");
      return rows;
    }
    if (data.problem) add(false, "WireGuard", "Không đọc được WireGuard trên máy này", "trouble");
    if (data.role === "nas") add(data.forwarding, "Chuyển tiếp gói tin", data.forwarding ? "Đang bật" : data.forwarding === false ? "Đang tắt" : "Không đọc được", "forward");
    const used = (data.interfaces || []).filter(i => i.port), clients = (data.interfaces || []).filter(i => i.client), texts = {ok: "Đang đồng bộ", setup: "Chưa cài xong", paused: "Đang tạm dừng", empty_export: "Đã kết nối, chưa có thiết bị được cấp quyền"};
    const clientTexts = {ok: "Đang đồng bộ với Controller", starting: "Đang kết nối…", off: "Đã tắt VPN", paused: "Controller đang tạm khóa máy này", gone: "Đã bị xóa trên Controller", lost: "Chưa hỏi được VPS, đang dùng cấu hình gần nhất", error: "Cần kiểm tra, xem nhật ký ở Tổng quan"};
    if (!used.length && !clients.length) add(false, "Kết nối Controller", "Chưa có interface nào kết nối với Controller", "join");
    for (const i of clients) {
      const c = i.client, level = c.state === "ok" ? true : ["starting", "off", "lost"].includes(c.state) ? null : false;
      add(level, "Kết nối Controller", c.message || clientTexts[c.state] || clientTexts.error, "join");
    }
    for (const i of used) {
      add(i.state === "ok" ? true : i.state === "error" ? false : null, i.interface, (texts[i.state] || "Cần kiểm tra, xem nhật ký ở Tổng quan") + (i.controller ? ` · Controller ${i.controller}` : ""), "join");
      if (i.rules !== null) add(i.rules, `${i.interface}: chia sẻ mạng`, i.rules ? "Đủ" : i.why || "Đang thiếu, chương trình sẽ tự tạo lại", "forward");
      if (i.firewall) add(false, `${i.interface}: tường lửa`, i.firewall.text, "firewall");
    }
    return rows;
  }
  const PRIVATE = /^(10|127)\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|^0\.0\.0\.0$/;
  function masked(text) {
    for (const name of [data.controller?.host, ...(data.interfaces || []).flatMap(i => [hostOf(i.vps), hostOf(i.controller)])]) if (name && !/^[\d.]+$/.test(name)) text = text.replaceAll(name, "ten-mien-da-che");
    return text.replace(/\b\d{1,3}(\.\d{1,3}){3}\b/g, ip => PRIVATE.test(ip) ? ip : "x.x.x.x");
  }
  function support() {
    const box = el("section"), rep = el("section");
    box.append(el("h2", "Kiểm tra nhanh"));
    if (!data.signed) { box.append(p("Đăng nhập trang quản trị rồi mở lại mục này để xem tình trạng từng phần.")); return [box, askSection()]; }
    const rows = checks(), again = el("button", "Kiểm tra lại");
    box.append(list("ul", rows.map(([state, name, text, part]) => {
      const li = el("li"), info = el("div"); info.append(el("b", name), el("small", text));
      if (state !== true) { const a = el("a", "Xem cách xử lý"); a.href = "#guide-" + part; info.append(a); }
      li.append(el("span", state === true ? "✓" : state === false ? "✕" : "?", state === true ? "ok" : state === false ? "bad" : "unsure"), info); return li;
    }), "check"), again);
    again.onclick = async () => { again.disabled = true; again.textContent = "Đang kiểm tra…"; await load(); draw(); };
    const text = masked([`WG Suite bản ${data.version} · ${NAMES[data.role]} · ${new Date().toLocaleString("vi-VN")}`, ...rows.map(([s, name, t]) => `[${s === true ? "OK" : s === false ? "LỖI" : "?"}] ${name}: ${t}`)].join("\n"));
    rep.append(el("h2", "Báo cáo để nhờ hỗ trợ"), p("Chép đoạn này gửi cho người hỗ trợ. IP công khai và tên miền đã được che, không có khóa hay mật khẩu. Tên máy và IP nội bộ vẫn còn, hãy đọc lại trước khi gửi."), cmd(text));
    return [box, rep, askSection()];
  }
  function askSection() {
    const s = el("section"), win = data.role === "windows";
    s.append(el("h2", "Khi cần gửi thêm log"), p("Lấy 50 dòng log gần nhất:"));
    if (win) s.append(cmd('Get-Content "$env:ProgramData\\WG-Agent\\logs\\agent.log" -Tail 50 -Encoding UTF8'));
    else s.append(p("Tìm tên container:"), cmd("sudo docker ps --format '{{.Names}}  {{.Image}}' | grep wg-suite"), p("Thay TEN bằng tên vừa thấy:"), cmd("sudo docker logs --tail 50 TEN"));
    s.append(warn("Trước khi gửi, xóa mã cài đặt, IP công khai và tên miền. Không bao giờ gửi PrivateKey, mã kết nối `WGS1.…`, file `.wgbackup`, mật khẩu hoặc QR của thiết bị."));
    return s;
  }

  function about() {
    const make = (title, ...nodes) => { const s = el("section"); s.append(el("h2", title), ...nodes); return s; };
    const cards = el("div", undefined, "cards"), card = (title, ...items) => { const d = el("div"); d.append(el("b", title), points(...items)); return d; };
    cards.append(
      card("Controller · VPS", "Tạo thiết bị kèm QR và file config", "Sửa tên, IP, DNS, dải mạng; tạm khóa, xóa", "Đổi IP và port UDP của NAS, máy Windows từ xa", "Link chia sẻ config có hạn, có loại mở một lần", "Tạo gói cài cho Windows, điền sẵn địa chỉ VPS", "Duyệt NAS và Windows bằng cách so mã", "Đặt tên máy, chọn gateway mặc định ra Internet", "Cấp hoặc thu quyền từng thiết bị trên từng gateway", "Lưu lượng, tốc độ, tình trạng bắt tay", "Sao lưu có mật khẩu, nhập lại trên VPS khác", "Chuyển sang VPS khác, agent tự đi theo", "Nhật ký thay đổi, có thời hạn", "Chẩn đoán, biểu đồ lưu lượng, hạn dùng của từng thiết bị", "Bật máy tính từ xa qua gateway"),
      card("Agent · NAS", "Xin tham gia và tự tạo interface", "Tự thêm, sửa, gỡ thiết bị theo Controller", "Cho thiết bị vào LAN và ra Internet qua NAS", "Cảnh báo khi tường lửa DSM chặn dải VPN", "Xem đường từ Controller tới Internet", "Quản lý nhiều interface, mỗi interface một Controller", "Dùng được interface có sẵn của WGDashboard"),
      card("Agent · Windows", "Cùng chức năng với NAS, chạy ngầm khi mở máy", "Tự mở port UDP trong Windows Firewall", "Chia sẻ mạng bằng NAT của Windows", "Chế độ chỉ làm client, tự nhận thay đổi", "Đọc cài đặt của agent Windows cũ để thay thế"));
    return [
      make("Dự án & mã nguồn",
        p("WG Suite là phần mềm **mã nguồn mở**, giấy phép **MIT**."),
        list("ul", [
          lilink("Mã nguồn: ", "github.com/lht99/wg-suite", "https://github.com/lht99/wg-suite"),
          lilink("Image Docker: ", "hub.docker.com/r/lht99/wg-suite", "https://hub.docker.com/r/lht99/wg-suite"),
          lilink("Nhà phát triển: lht99 · ", "github.com/lht99", "https://github.com/lht99")])),
      make("WG Suite là gì?", p("Phần mềm quản lý mạng riêng WireGuard gồm một **Controller** trên VPS và các **Agent** trên NAS hoặc máy Windows. Bạn quản lý thiết bị ở một nơi, các agent tự làm theo."), p("Thiết bị nối thẳng tới NAS khi mạng cho phép, nên dữ liệu không phải vòng qua VPS. Chỉ có VPS cũng dùng được, không bắt buộc có NAS.")),
      make("Chức năng", cards),
      make("Hoạt động thế nào?", steps("Bạn tạo thiết bị trên Controller. Controller thêm nó vào WireGuard của VPS và ghi quyền cho từng gateway.", "Agent luôn là bên gọi tới Controller. Agent giữ sẵn một kết nối chờ; khi danh sách đổi, Controller gửi luôn danh sách mới qua đó. Ngoài ra agent tự hỏi lại mỗi 2 giây.", "Agent so danh sách với WireGuard trên máy rồi chỉ sửa phần khác. Peer mà nó không quản lý được giữ nguyên.", "Khi thiết bị đổi mạng, VPS thấy địa chỉ mới và báo cho agent. Hai bên cùng gửi gói tin để mở đường qua router (UDP hole punching).")),
      make("Bảo mật", points("Dữ liệu giữa các máy được WireGuard mã hóa.", "Lệnh đồng bộ được ký bằng HMAC-SHA256 kèm thời gian và số dùng một lần. Nội dung lệnh không được mã hóa riêng; với interface do agent tạo, nó đi trong tunnel WireGuard.", "Laptop chế độ client không hỏi được qua VPN thì hỏi qua địa chỉ công khai của VPS. Câu trả lời được ký nên không sửa được, nhưng chưa mã hóa: người đứng giữa có thể đọc IP, tên máy và public key, không đọc được khóa riêng.", "Lần xin tham gia đầu tiên, khóa được gửi ở dạng mã hóa và chỉ sau khi bạn so mã và duyệt.", "Khóa riêng của NAS và Windows được tạo tại chỗ và không rời máy đó. Trên Windows, khóa và cài đặt được mã hóa theo máy (DPAPI): chép sang máy khác không dùng được. Quản trị viên của chính máy đó vẫn có thể lấy được khóa.", "Khóa riêng của điện thoại, máy tính do Controller tạo được lưu trên VPS để mở lại QR. Ai đọc được thư mục dữ liệu là đọc được khóa.", "Mỗi gateway có thể có khóa riêng: Cài đặt → Khóa của gateway. Khi đã ngừng nhận khóa chung, lộ khóa ở một máy không dùng được để giả làm máy khác.", "Web VPS mặc định chỉ mở trong chính VPS. Đăng nhập sai nhiều lần sẽ bị tạm khóa, và bật được đăng nhập hai lớp.", "Mở web từ xa an toàn: dùng SSH tunnel, hoặc đặt Cloudflare Access trước trang để thêm một lớp đăng nhập mà không phải mở port web ra Internet (cách đặt xem README)."),
        warn("Phần mã hóa lúc xin tham gia do dự án tự ghép từ các thuật toán chuẩn và chưa được bên độc lập kiểm định.")),
      make("Dữ liệu nằm ở đâu?", table(["Nơi", "Thư mục", "Có gì"], [["VPS, NAS", "Thư mục gắn vào `/state` trong stack", "Tài khoản, khóa, thiết bị, interface do chương trình tạo"], ["Windows", "`C:\\ProgramData\\WG-Agent`", "Như trên, cùng file log"]]), p("Mất thư mục này là mất khóa và danh sách thiết bị. Trên VPS hãy dùng nút Sao lưu.")),
      make("Giới hạn", points("Chỉ hỗ trợ IPv4.", "Một số nhà mạng hoặc router đổi port theo từng đích, khi đó không nối thẳng được nếu không chuyển tiếp port.", "Chương trình không tự sửa tường lửa DSM và tường lửa của nhà cung cấp VPS.")),
      make("Phiên bản", p(data.signed ? `Máy này là **${NAMES[data.role]}**, đang chạy bản **${data.version}**.` : `Máy này là **${NAMES[data.role]}**. Đăng nhập để xem phiên bản.`), ...(data.machines?.length ? [table(["Agent", "IP", "Loại", "Phiên bản"], data.machines.map(m => [m.label || "Chưa đặt tên", m.wg_ip, m.machine || "Chưa rõ", m.version.replace("-win", "") || "Chưa rõ"]))] : []), p("Dùng Python, thư viện cryptography, WireGuard và SQLite. Agent liên lạc với Controller của bạn. Cả hai hỏi GitHub và Docker Hub số bản mới nhất, vài giờ một lần, không gửi kèm thông tin nào về hệ thống và không tự tải hay cài gì."))
    ];
  }

  function draw(stay) {
    const wanted = location.hash.slice(1), [name, part] = wanted.split("-"), view = ["guide", "support", "about"].includes(name) ? name : "guide", key = view + role;
    if (part) role = data.role;
    for (const a of document.querySelectorAll(".tabs a")) if (a.getAttribute("href") === "#" + view) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    $("page").replaceChildren(...{guide, support, about}[view]());
    if (part && !stay) $("part-" + part)?.scrollIntoView(); else if (!stay && key !== shown) scrollTo(0, 0);
    shown = key;
  }
  async function load() {
    const r = await fetch(guideApi, {cache: "no-store"}); if (!r.ok) throw new Error("Lỗi " + r.status);
    try { data = await r.json(); } catch { throw new Error(`Phản hồi không hợp lệ (${r.status})`); }
    if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error(`Phản hồi không hợp lệ (${r.status})`);
    role = role || data.role; $("title").textContent = `Hướng dẫn · ${NAMES[data.role]}` + (data.version ? ` · bản ${data.version}` : "");
    if (guideApi === "/controller/api/guide") $("home").href = "/controller/";
    if (guideApi === "/agent/api/guide") {
      $("home").href = "/agent/";
      const nav = $("interfaces");
      for (const item of data.web.interfaces || []) {
        const a = el("a", item.name);
        a.href = item.path;
        nav.append(a);
      }
      nav.hidden = !nav.children.length;
    }
    if (!data.signed) $("home").textContent = "← Về trang đăng nhập";
  }
  addEventListener("hashchange", () => draw());
  load().then(() => draw()).catch(e => { $("page").textContent = "Không tải được hướng dẫn: " + e.message; });
})();
