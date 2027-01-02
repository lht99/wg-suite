# WG Suite

![WG Suite — tổng quan](docs/images/hero.svg)

Quản lý WireGuard bằng trang web: một **Controller** trên VPS, và **agent** trên NAS hoặc máy Windows. Một image Docker dùng cho cả VPS và NAS.

Beta151.1 bổ sung kênh beta theo từng agent, trạng thái DNS đã xác thực và phục hồi cập nhật Windows; rollback về 150 bằng image `lht99/wg-suite:150`.

Beta150.1 bổ sung công tắc kênh beta theo từng agent Windows và hiển thị trạng thái DNS dự phòng; rollback về bản ổn định 149 bằng image `lht99/wg-suite:149`.

Bản ổn định 150 giữ các tính năng này; rollback về 149 dùng image `lht99/wg-suite:149`.

Bản ổn định 151 giữ kênh beta, trạng thái DNS và phục hồi Windows; rollback về 150 dùng image `lht99/wg-suite:150`.

*Self-hosted WireGuard management: a controller on your VPS, agents on NAS and Windows. The interface is in Vietnamese.*

> **Lưu ý:** toàn hệ thống dùng **IPv4**; chưa hỗ trợ IPv6. Vấn đề bảo mật xin xem [SECURITY.md](SECURITY.md).

## Tính năng

- **Thiết bị**: thêm bằng QR, file hoặc link có hạn; tạm khóa, hạn dùng, đổi IP, chẩn đoán.
- **Thiết bị** hiện IP công khai khi còn bắt tay và đo Ping từ gateway mỗi 10 giây khi mở tab. **Trace** trong Chẩn đoán route chạy riêng, tối đa 20 chặng.
- **Chẩn đoán route**: chọn máy nguồn để đo Ping các đích được cấp quyền và hai đích Internet trên sơ đồ.
- **Nhiều gateway**: NAS và máy Windows đưa thiết bị vào mạng nhà và ra Internet, nối thẳng khi mạng cho phép.
- **Quyền theo từng gateway**: sửa AllowedIPs và thấy ngay agent đang dùng gì.
- **Tốc độ và lưu lượng trực tiếp**, kèm biểu đồ 30 ngày.
- **Route thủ công** ngay trên agent, không chờ Controller.
- **Bật máy từ xa (WoL)** trong mạng LAN của gateway.
- **Remote Desktop qua VPN**: người dùng Windows tự bật, chỉ mở cho dải VPN.
- **Laptop Windows** tự nhận cấu hình mới, không cần quét lại QR; về nhà tự nối thẳng trong LAN.
- **DDNS cho gateway**: nhà đổi IP, điện thoại không phải quét lại.
- **An toàn**: đăng nhập hai lớp, khóa riêng từng gateway, nhật ký.
- **Sao lưu** mỗi ngày, khôi phục agent, chuyển sang VPS khác.
- Dùng được trên **điện thoại**, máy tính bảng và máy tính.

[Cài trên VPS](#cài-trên-vps) · [NAS](#cài-trên-nas) · [Windows](#cài-trên-windows) · [Cập nhật](#cập-nhật) · [Xem ảnh](#ảnh-từng-tính-năng) · [Bấm ở đâu](#bấm-ở-đâu) · [Thay đổi từng bản](CHANGELOG.md)

## Cài trên VPS

Tạo file `compose.yml`:

```yaml
services:
  wg-suite:
    image: lht99/wg-suite:latest
    container_name: wg-suite
    network_mode: host                 # bắt buộc: cần mạng host để dựng WireGuard
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    cap_add: [NET_ADMIN, NET_RAW]      # bắt buộc: để tạo/quản lý interface WireGuard
    security_opt: [ "no-new-privileges:true" ]
    stop_grace_period: 20s
    logging:                           # NAS Synology: XÓA 3 dòng này nếu không DSM không hiện log
      driver: json-file
      options: {max-size: "10m", max-file: "3"}
    tmpfs: [ /tmp, /run ]              # bắt buộc khi read_only: nơi ghi tạm
    environment:
      WG_MODE: "controller"            # ★ BẮT BUỘC — "controller" trên VPS, "agent" trên NAS

      # ----- Dưới đây đều KHÔNG bắt buộc, bỏ dấu # khi cần -----
      # WEB_PORT: "18080"              # Port trang quản trị. Mặc định: VPS tự chọn port trống; NAS bắt đầu 44350
      # WEB_BIND: "192.168.1.10"       # Địa chỉ trang web nghe. Mặc định: VPS trong máy; NAS tự tìm IP LAN
      # WEB_HOSTS: "vpn.example.com"   # Danh sách host/domain được phép mở trang (chặn DNS-rebinding) khi mở qua tên miền
      # WG_SYNC_MAX_PER_SOURCE: "64"   # Số kết nối đồng bộ tối đa từ một IP công khai (nhiều thiết bị sau cùng NAT)
      # WG_SYNC_MAX_OPEN: "256"        # Tổng số kết nối đồng bộ cùng lúc
    volumes:
      - /home/controller/state:/state  # bắt buộc: giữ khóa & tài khoản. NAS: ví dụ /volume1/docker/wg-suite/state
```

```bash
mkdir -p state && sudo docker compose up -d && sudo docker logs wg-suite
```

Log hiện địa chỉ trang web và mã cài đặt. Trang web chỉ mở trong VPS; log có sẵn lệnh SSH tunnel để mở từ máy của bạn.

Mở trên tường lửa của VPS và của nhà cung cấp: TCP 9555 (đồng bộ) và port UDP của WireGuard mà trang hiện ra.

### Một cổng web cho Controller

Trang quản trị mở tại `/controller/`, cài đặt tại `/controller/install` và `/controller/settings`. Hướng dẫn tại `/guide`, link chia sẻ tại `/controller/share`. Các đường dẫn cũ chuyển sang đường mới trong một bản. Healthcheck dùng `/controller/ready`.

Cloudflare Tunnel dùng một hostname và một upstream tới cổng `VPS_WEB_PORT`. Khai hostname trong `VPS_WEB_HOSTS`. Khi cloudflared chạy cùng máy, giữ bind loopback và trỏ upstream tới cổng đang nghe. Nếu bind IP LAN, khai proxy trong `VPS_WEB_TRUSTED_PROXIES` hoặc `WEB_TRUSTED_PROXIES`; Controller chỉ tin `X-Forwarded-Proto` và `Cf-Connecting-Ip` từ proxy trong danh sách. Cổng đồng bộ TCP và WireGuard UDP giữ riêng.

### Một cổng web cho agent

Dùng `WEB_PORT` cho quản lý tại `/agent/`, từng interface tại `/agent/i/<interface>/` và Hướng dẫn tại `/guide`. Với Cloudflare Tunnel, giữ `WEB_BIND=127.0.0.1`, dùng một hostname trỏ đến `http://127.0.0.1:WEB_PORT` và khai hostname trong `WEB_HOSTS`. Nếu bind IP LAN, khai đúng địa chỉ cloudflared trong `WEB_TRUSTED_PROXIES`; Origin sai sẽ bị chặn và không được nới lỏng kiểm tra.

Cổng interface cũ mặc định đóng. Khi cần chuyển tiếp relay cũ, đặt `WEB_LEGACY_PORTS=1` rồi khởi động lại agent. Bản chuyển tiếp 145 chỉ mở lại các cổng đã lưu trước nâng cấp.

Đăng xuất agent làm hết hạn cookie; phiên agent stateless sẽ tự mất hiệu lực khi đổi mật khẩu hoặc khởi động lại dịch vụ.

### Bảo vệ web quản trị khi mở ra ngoài (Cloudflare Access)

Trang quản trị mặc định chỉ nghe trong VPS. Có hai cách mở từ xa mà **không** phơi nó ra Internet:

- **Nhanh, tạm thời — SSH tunnel.** Log của Controller đã in sẵn lệnh; chạy trên máy bạn rồi mở `http://localhost:<port>`.
- **Lâu dài, có đăng nhập — Cloudflare Tunnel + Access.** Đặt một lớp đăng nhập của Cloudflare trước trang, không mở thêm port nào:
  1. Trên VPS, cài `cloudflared` và đăng nhập: `cloudflared tunnel login`.
  2. Tạo tunnel: `cloudflared tunnel create wg`, rồi cấu hình `ingress` trỏ tới web cục bộ `http://localhost:18080` (đổi `18080` thành port web trong log nếu khác) và gắn một hostname của bạn, ví dụ `wg.vi-du.com`.
  3. Chạy tunnel: `cloudflared tunnel run wg` (nên đặt thành dịch vụ để tự chạy lại).
  4. Trên Cloudflare Zero Trust → **Access → Applications**, thêm ứng dụng self-hosted cho đúng hostname đó, rồi tạo policy chỉ cho email hoặc nhóm của bạn. Ai vào trang cũng phải đăng nhập Cloudflare trước.

Vẫn **không mở** port web ra Internet trên tường lửa; chỉ cần TCP 9555 và port UDP WireGuard như trên. Lớp này cộng thêm với đăng nhập hai lớp sẵn có của trang.

## Cài trên NAS

Dùng cùng file, đổi `WG_MODE` thành `"agent"` và `volumes` thành thư mục trên NAS, ví dụ `/volume1/docker/wg-suite/state:/state`.
Nhân của NAS phải hỗ trợ WireGuard. Mở trang trong log, nhập địa chỉ VPS, rồi duyệt trên web của VPS sau khi so mã.

## Cài trên Windows

Trên web của VPS: **Gateway → Tạo gói Windows**. Máy cần có [WireGuard](https://www.wireguard.com/install/) và Python 64-bit. Xem [windows/README.md](windows/README.md).

## Cập nhật

Trang web tự hỏi GitHub và Docker Hub xem có bản mới không, và chỉ báo cho bạn; không có gì được cài khi bạn chưa bấm. Nâng VPS trước.

- **VPS, NAS**: đổi số bản ở dòng `image:`, kéo lại image, giữ nguyên thư mục `state`.
- **Windows**: khi VPS đã lên bản mới, bấm **Cập nhật** ở Tổng quan của agent. Khóa và cài đặt được giữ.

Thư mục `state` chứa khóa riêng và tài khoản. Hãy giữ kín và sao lưu.

## Biến môi trường (Docker compose)

Đặt trong mục `environment:` của `compose.yml`. Hầu hết để trống là chạy được; danh sách này để tham khảo.

| Biến | Ý nghĩa | Mặc định |
|---|---|---|
| `WG_MODE` | `controller` trên VPS, `agent` trên NAS | bắt buộc |
| `WEB_PORT` | Port trang quản trị | VPS tự chọn port trống; NAS bắt đầu từ 44350 |
| `WEB_BIND` | Địa chỉ cho trang web nghe | NAS tự tìm IP LAN |
| `WG_SYNC_MAX_PER_SOURCE` | Số kết nối đồng bộ tối đa từ một IP công khai (nhiều thiết bị sau cùng NAT) | 64 |
| `WG_SYNC_MAX_OPEN` | Tổng số kết nối đồng bộ cùng lúc | 256 |

Các biến đặt tự động khi cài, bình thường không cần sửa tay: `WG_SYNC_PORT` (port đồng bộ TCP), `WG_NETWORK` (dải VPN), `WG_AGENT_REGISTRATION_KEY` (khóa đăng ký, là bí mật — không chia sẻ), `WG_SYNC_BIND` (địa chỉ cổng đồng bộ nghe).

## Ảnh từng tính năng

Ảnh chụp từ hệ thống chạy thử với dữ liệu giả.

### Tổng quan

Tốc độ và lưu lượng qua VPS, trạng thái từng gateway, việc cần xử lý.

![Tổng quan của Controller](docs/images/tong-quan.png)

### Danh sách thiết bị

Mỗi thiết bị hiện tốc độ và lưu lượng qua gateway đưa nó ra Internet, cập nhật mỗi giây. Bấm **Xem thêm** để có bảng từng gateway và VPS.

![Danh sách thiết bị, mở phần Xem thêm](docs/images/thiet-bi.png)

### Thêm thiết bị bằng QR, file hoặc link

**Thiết bị → Thêm thiết bị**: đặt tên, chọn gateway rồi quét QR bằng ứng dụng WireGuard. Có thể gửi link chia sẻ có hạn, đặt ngày hết hạn, tạm khóa.

![Form thêm thiết bị](docs/images/them-thiet-bi.png)

Thiết bị được dùng nhiều gateway thì chọn vài cái cần dùng cho mã QR; quyền của nó không đổi.

![Chọn gateway cho mã QR](docs/images/qr-chon-gateway.png)

### Nhiều gateway: NAS và máy Windows

Thiết bị nối thẳng tới gateway khi mạng cho phép. Chọn gateway mặc định ra Internet, đổi tên, IP và port UDP từ xa.

![Mục Gateway](docs/images/gateway.png)

### Quyền và AllowedIPs theo từng gateway

**Thiết bị → Quyền**: mỗi dòng ghi luôn agent đang dùng gì và đã khớp chưa.

![Quyền của một thiết bị](docs/images/quyen.png)

### Biểu đồ lưu lượng 30 ngày

**Thiết bị → Khác → Lưu lượng**, gồm cả phần đi thẳng tới gateway.

![Biểu đồ lưu lượng](docs/images/bieu-do.png)

### Trang của agent

Agent có trang riêng: trạng thái đồng bộ, từng thiết bị đang nối vào, tốc độ trực tiếp.

![Thiết bị trên trang agent](docs/images/agent.png)

**Route thủ công**: cho một IP hoặc dải mạng đi qua một máy trong VPN, có hiệu lực ngay, không chờ Controller. Tab **Cài đặt** của agent.

![Route thủ công](docs/images/route-thu-cong.png)

### Laptop Windows tự cập nhật

Chế độ **chỉ làm client** tự nhận thay đổi từ Controller, không cần quét lại QR.

Khi chọn một gateway sau NAT làm đường ra Internet, bật **"Tự chuyển Internet qua VPS"** trong phần sửa thiết bị: nếu punch trực tiếp tới gateway chết, laptop tự đưa Internet tạm qua VPS rồi tự quay lại gateway khi kết nối hồi phục. Để biết đường còn sống, client tự mở thử kết nối ra `1.1.1.1`/`8.8.8.8`. Thiết bị QR tĩnh không tự chuyển được.

![Agent Windows chỉ làm client](docs/images/agent-windows.png)

### Remote Desktop (RDP) qua VPN

Trong tab **Cài đặt** của agent, mặc định tắt. Người dùng máy Windows đọc cảnh báo rồi tự bật; agent chỉ mở tường lửa cho dải VPN, tắt thì trả lại như trước. Controller ghi máy nào cho phép RDP. Windows bản Home không dùng được.

![Cảnh báo trước khi bật RDP](docs/images/rdp.png)

### Dùng được trên điện thoại

<p><img src="docs/images/dien-thoai-1.png" width="300" alt="Tổng quan trên điện thoại"> <img src="docs/images/dien-thoai-2.png" width="300" alt="Danh sách thiết bị trên điện thoại"></p>

## Bấm ở đâu

| Muốn | Bấm ở đâu |
|---|---|
| Đặt DDNS cho nhà | **Gateway → Đặt DDNS** |
| QR dùng khi ở nhà | **Thiết bị → QR / config → Dùng ở đâu** |
| Tìm lỗi kết nối của một máy | **Thiết bị → Khác → Chẩn đoán** |
| Tìm điểm nghẽn | **Chẩn đoán route** → chọn máy nguồn → **Đo máy nguồn** |
| Xem mất kết nối và đường sync | **Chẩn đoán route → Đường đồng bộ và nhật ký kết nối**. Relay chỉ dùng node được cấp quyền có trang web sẵn truy cập được qua VPN. |
| Bật máy tính đang tắt (Wake-on-LAN) | **Thiết bị → Bật máy (WoL)** ở dòng của gateway |
| Cho một dải mạng nằm sau một máy | **Thiết bị → Quyền**, sửa AllowedIPs |
| Đăng nhập hai lớp cho Controller | **Cài đặt → Tài khoản** |
| Bắt buộc hoặc tắt OTP trên mọi agent | **Gateway → Đăng nhập hai lớp trên agent** |
| Đặt lại mật khẩu, OTP của agent | **Thiết bị → Khác → Mật khẩu, OTP agent** |
| Quên mật khẩu agent | Trang đăng nhập của agent → **Gửi yêu cầu hỗ trợ**, rồi duyệt trên Controller |
| Khôi phục agent, thay máy hỏng | **Gateway → Sao lưu agent** |
| Tự sao lưu, chuyển sang VPS khác | **Cài đặt → Sao lưu và chuyển VPS** |
| Port, keepalive, RDP, OTP, mật khẩu của agent | Trang agent, tab **Cài đặt** |

Thay đổi trên Controller tới agent gần như ngay lập tức. Hướng dẫn đầy đủ nằm trong trang **Hướng dẫn** của Controller và agent.

## Phát triển

```bash
python -X utf8 tests/run.py                    # cần Python 3.12+, cryptography, Node.js
python tools/build_windows.py                  # tạo lại windows/app và app/windows sau khi sửa agent
cd windows && python -X utf8 -m unittest discover tests   # chỉ trên Windows
sudo docker build --network host -t wg-suite:dev .
```

Phần Windows trong `windows/app/agent` và `app/windows` được tạo từ `app/next/agent`; hãy sửa ở đó rồi chạy `tools/build_windows.py`.

Phát hành ổn định: sửa số trong `app/common/version.py`, chạy lại lệnh tạo phần Windows, commit, rồi gắn tag cùng số, ví dụ `v101`. GitHub Actions build image và tạo Release.

Bản chính thức 147 dùng image `147` và `latest`. Bản quay về an toàn là 146.

### Beta147.3

Beta dùng image theo mục beta tương ứng; bản quay về an toàn của stable 149 là 148.

Máy Windows đang ở beta có thể tự cập nhật lên beta mới từ Controller khi bật tự cập nhật. Máy ở bản chính thức tự cập nhật lên bản chính thức mới và không tự lên beta.

Sau khi beta được phát hành, dùng `docker compose -f compose.yml -f compose.beta.yml` trên máy thử. Sao lưu dữ liệu và giữ image 146 để quay lui. Agent ổn định không tự cập nhật lên beta. Xem checklist và cách quay lui trong [TESTING.md](TESTING.md).

Các kịch bản kiểm thử và việc còn lại: [TESTING.md](TESTING.md). Thay đổi của từng bản: [CHANGELOG.md](CHANGELOG.md).

### Beta149.5

Bản beta cuối trước stable 149: DNS dự phòng có trạng thái và kênh beta riêng cho agent Windows; rollback về 148 bằng image `lht99/wg-suite:148`.

### Beta149.4

Hiển thị DNS đang dùng và cho phép chọn kênh beta riêng cho từng agent Windows; mặc định không tự nhận beta. Rollback về 148 bằng image `lht99/wg-suite:148`.

### Beta149.3

Client có DNS chính và DNS dự phòng theo gateway; cấu hình cũ chỉ có một DNS vẫn tương thích. Rollback về 148 bằng image `lht99/wg-suite:148`.

### Beta149.2

Bản beta này sửa việc xoay phiên 2FA không làm gián đoạn thao tác đang thực hiện. Rollback về 148 bằng image `lht99/wg-suite:148`.

### Beta149.1

Beta bổ sung thu hồi session bằng epoch, rate-limit web theo visitor/endpoint,
audit export JSON/CSV đã lọc dữ liệu nhạy cảm và ký digest image trong workflow.
Chưa kiểm chứng mạng WireGuard thật; rollback về image `lht99/wg-suite:148`.

## Giấy phép

[MIT](LICENSE). WireGuard là nhãn hiệu đã đăng ký của Jason A. Donenfeld; dự án này không liên kết với dự án WireGuard.
### Beta148.1

Beta dùng image `lht99/wg-suite:beta148.1`; rollback về bản chính thức 147. Beta cần kiểm tra thực tế Cloudflare, enrollment và tải file trước khi phát hành chính thức.

### Beta148.2

Beta dùng image `lht99/wg-suite:beta148.2`; rollback về bản chính thức 147.

### Beta148.3

Beta dùng image `lht99/wg-suite:beta148.3`; bổ sung xác thực session relay/ack, JSON lỗi cho settings theo tiền tố interface,
kiểm tra conflict enrollment, trusted proxy Cloudflare và xoay log Windows an toàn. Chưa kiểm chứng mạng WireGuard thật; rollback về 147.

### Beta148.4

Beta dùng image `lht99/wg-suite:beta148.4`; bổ sung kiểm tra lại IP enrollment trước `wg set`, rollback peer khi ghi DB lỗi,
kiểm identity ở long-poll, trusted proxy hợp nhất và retry endpoint history. Chưa kiểm chứng mạng WireGuard thật; rollback về 147.

### Beta148.5

Beta dùng image `lht99/wg-suite:beta148.5`; sửa duyệt gateway theo đúng dải mạng của interface Controller. Chưa kiểm chứng mạng WireGuard thật; rollback về 147.

### Bản 149

Bản chính thức dùng image `lht99/wg-suite:149`; gồm DNS dự phòng có trạng thái, kênh beta theo từng agent và bản vá audit. Rollback về bản 148 dùng image `lht99/wg-suite:148`.

### Bản 148

Bản chính thức dùng image `lht99/wg-suite:148`; gồm các sửa lỗi relay/session, enrollment theo network thật, JSON API prefixed,
trusted proxy và retry file Windows. Có thể quay về image `lht99/wg-suite:147`.

