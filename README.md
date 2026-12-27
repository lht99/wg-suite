# WG Suite

Quản lý WireGuard bằng trang web: một **Controller** trên VPS, và **agent** trên NAS hoặc máy Windows làm gateway. Một image Docker dùng cho cả VPS và NAS.

*A web-managed WireGuard controller (VPS) with gateway agents (NAS, Windows). The interface is in Vietnamese.*

## Có gì

- Tạo thiết bị bằng mã QR hoặc file config, chia sẻ bằng link, tạm khóa, xóa.
- NAS và máy Windows làm gateway: thiết bị vào mạng LAN và ra Internet qua chúng, kết nối thẳng (UDP hole punching) khi có thể.
- Máy Windows chỉ làm client: tự thêm peer và tự cập nhật theo Controller.
- AllowedIPs, quyền theo từng gateway, và trạng thái agent đang dùng giá trị nào.
- Sao lưu, chuyển Controller sang VPS khác, cập nhật Windows bằng một nút.

## Cài trên VPS

Tạo file `compose.yml`:

```yaml
services:
  wg-suite:
    image: lht99/wg-suite:110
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
- **Windows**: khi VPS đã lên bản mới, bấm **Cập nhật** ở Tổng quan của agent. Riêng bản 104 không có nút này: trên web của VPS bấm **Gateway → Tạo gói Windows**, giải nén rồi chạy `Install.cmd`. Khóa và cài đặt được giữ.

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

Thay đổi của từng bản: [CHANGELOG.md](CHANGELOG.md).

## Giấy phép

[MIT](LICENSE). WireGuard là nhãn hiệu đã đăng ký của Jason A. Donenfeld; dự án này không liên kết với dự án WireGuard.
