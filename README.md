# WG Suite

Quản lý WireGuard bằng trang web: một **Controller** trên VPS, và **agent** trên NAS hoặc máy Windows làm gateway. Một image Docker dùng cho cả VPS và NAS.

*A web-managed WireGuard controller (VPS) with gateway agents (NAS, Windows). The interface is in Vietnamese.*

<!-- Ảnh giới thiệu: đặt file vào docs/images/ đúng tên bên dưới, rồi bỏ dấu chú thích ở dòng đó.
![Tổng quan Controller](docs/images/controller.png)
![Danh sách thiết bị](docs/images/devices.png)
![Trang agent](docs/images/agent.png)
![Laptop chỉ làm client](docs/images/client.png)
-->

## Tính năng và cách dùng

Trên web của VPS (**Controller**):

| Muốn | Bấm ở đâu |
|---|---|
| Thêm điện thoại, máy tính bằng QR hoặc file | **Thiết bị → Thêm thiết bị** |
| Sửa, đổi IP, tạm khóa, hạn dùng, chia sẻ link | **Thiết bị**, nút trên dòng của máy hoặc **Khác** |
| Cho một dải mạng đi qua một máy | **Thiết bị → Quyền**, sửa AllowedIPs; dòng bên dưới ghi agent đã áp dụng chưa |
| Thêm NAS, máy Windows làm gateway | Gửi yêu cầu từ agent, so mã ở **Gateway → Chờ duyệt** |
| Laptop Windows tự cập nhật, không cần QR | **Gateway → Tạo gói Windows**, loại chỉ làm client |
| Bật máy tính đang tắt (Wake-on-LAN) | **Thiết bị → Bật máy (WoL)** ở dòng của gateway |
| Xem tốc độ trực tiếp qua VPS và qua từng gateway | **Tổng quan** và **Thiết bị**, tự cập nhật mỗi giây |
| Mã QR chỉ gồm vài gateway | **Thiết bị → QR / config → Chọn gateway cho mã QR này** |
| Tìm lỗi, xem lưu lượng | **Thiết bị → Khác → Chẩn đoán**, **Lưu lượng** |
| Đặt lại mật khẩu, OTP của agent | **Thiết bị → Khác → Mật khẩu, OTP agent** |
| Bắt buộc hoặc tắt OTP trên mọi agent | **Gateway → Đăng nhập hai lớp trên agent** |
| Khôi phục agent, thay máy hỏng | **Gateway → Sao lưu agent** |
| Sao lưu hoặc chuyển sang VPS khác | **Cài đặt → Sao lưu và chuyển VPS** |

Trên trang của **agent** (NAS, Windows):

| Muốn | Bấm ở đâu |
|---|---|
| Đi tới một IP hoặc dải mạng qua một máy khác, không chờ Controller | Tab **Cài đặt → Route thủ công** |
| Bật hoặc tắt OTP, đổi mật khẩu | **Tất cả interface → Tài khoản** |
| Quên mật khẩu, mất điện thoại | Trang đăng nhập → **Gửi yêu cầu hỗ trợ**, rồi duyệt trên Controller |
| Đổi port, keepalive, địa chỉ VPS | **Tất cả interface → Port, keepalive và địa chỉ VPS** |

Thay đổi trên Controller tới agent gần như ngay lập tức. Hướng dẫn đầy đủ nằm trong trang **Hướng dẫn** của Controller và agent.

## Cài trên VPS

Tạo file `compose.yml`:

```yaml
services:
  wg-suite:
    image: lht99/wg-suite:115
    container_name: wg-suite
    network_mode: host
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    cap_add: [NET_ADMIN, NET_RAW]
    security_opt: ["no-new-privileges:true"]
    stop_grace_period: 20s
    tmpfs: [/tmp, /run]
    environment:
      WG_MODE: "controller"
    volumes:
      - ./state:/state
```

```bash
mkdir -p state && sudo docker compose up -d && sudo docker logs wg-suite
```

Log hiện địa chỉ trang web và mã cài đặt. Trang web chỉ mở trong VPS; log có sẵn lệnh SSH tunnel để mở từ máy của bạn.

Mở trên tường lửa của VPS và của nhà cung cấp: TCP 9555 (đồng bộ) và port UDP của WireGuard mà trang hiện ra.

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

## Phát triển

```bash
python -X utf8 tests/run.py                    # cần Python 3.12+, cryptography, Node.js
python tools/build_windows.py                  # tạo lại windows/app và app/windows sau khi sửa agent
cd windows && python -X utf8 -m unittest discover tests   # chỉ trên Windows
sudo docker build --network host -t wg-suite:dev .
```

Phần Windows trong `windows/app/agent` và `app/windows` được tạo từ `app/next/agent`; hãy sửa ở đó rồi chạy `tools/build_windows.py`.

Phát hành: sửa số trong `app/common/version.py`, chạy lại lệnh tạo phần Windows, commit, rồi gắn tag cùng số, ví dụ `v101`. GitHub Actions build image và tạo Release.

Các kịch bản kiểm thử và việc còn lại: [TESTING.md](TESTING.md). Thay đổi của từng bản: [CHANGELOG.md](CHANGELOG.md).

## Giấy phép

[MIT](LICENSE). WireGuard là nhãn hiệu đã đăng ký của Jason A. Donenfeld; dự án này không liên kết với dự án WireGuard.
