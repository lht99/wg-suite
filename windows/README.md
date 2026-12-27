# WG Agent cho Windows — bản 109

Cho máy Windows tham gia WG Controller như một NAS: xin duyệt, tự tạo tunnel, đồng bộ thiết bị, kết nối thẳng (punch) và
chia sẻ mạng. Dùng chung lõi với agent NAS trong `app/next/agent`. VPS cần bản 75 trở lên, nên dùng 82 trở lên để punch nhanh.

## Cần có
- Windows 10/11 hoặc Server 2019 trở lên, 64-bit.
- WireGuard: https://www.wireguard.com/install/
- Python 3.10 trở lên, 64-bit, từ python.org (không dùng bản Microsoft Store). Trình cài chép riêng một bản vào Program Files.

## Cài và nâng cấp
Giải nén, bấm chuột phải `Install.cmd` → **Run as administrator**. Cửa sổ cài hiện đường link và mã cài đặt, trình duyệt
tự mở trang đó. Những lần sau bấm biểu tượng **WG Agent** trên desktop. Gói tải từ web VPS (Gateway → Tạo gói Windows) đã điền sẵn địa chỉ VPS. Cài lỗi thì cửa sổ ghi rõ dừng ở bước nào; chi tiết trong
`%TEMP%\wg-agent-install.log`.
Nâng cấp: chạy `Install.cmd` của bản mới. Cài đặt và khóa được giữ, tunnel không bị tắt.
Khi Controller lên bản mới, **Tổng quan** của agent hiện nút **Cập nhật**. Agent tải gói từ Controller, kiểm tra chữ ký rồi tự cài;
bản mới không chạy được thì bản cũ tự chạy lại. Riêng bản 104 không có nút này: lên bản sau bằng `Install.cmd`.
Đổi port trang web: `Install.cmd -Port 44380`.

## Nằm ở đâu
- Chương trình: `C:\Program Files\WG Agent`
- Khóa, cài đặt, log: `C:\ProgramData\WG-Agent` (chỉ SYSTEM và quản trị viên đọc được)
- Khóa riêng và khóa đăng ký được mã hóa bằng DPAPI của tài khoản SYSTEM: chép thư mục sang máy khác không dùng được. Quản trị viên của chính máy này
  vẫn có thể lấy được khóa. Cài lại Windows thì phải kết nối lại với Controller. Nghi máy bị chiếm: xóa máy đó trên Controller và đổi khóa đăng ký.
- Tác vụ tự chạy khi mở máy: Task Scheduler → `WG-Agent`
- Tunnel do agent tạo là dịch vụ `WireGuardTunnel$wgs0`, không hiện trong danh sách của ứng dụng WireGuard.

## Chia sẻ mạng
Agent bật forwarding và tạo NAT (NetNat) cho dải IP của tunnel. Một số máy chưa có NetNat; trang web sẽ báo. Khi đó bật Hyper-V hoặc
Containers trong Windows Features rồi khởi động lại máy. Chưa có NetNat thì thiết bị vẫn tới được chính máy Windows.

## Gỡ
`Uninstall.cmd` trong `C:\Program Files\WG Agent`. Thêm `-RemoveData` để xóa cả khóa và cài đặt.

## Từ agent Windows cũ (`win_gateway_agent.py`)
Trang tự tìm agent cũ và đọc cài đặt của nó.

- **Giữ Controller cũ, giữ IP và khóa**: chọn "Dùng interface có sẵn", bấm "Kiểm tra và thay thế agent cũ". Không cần xin duyệt lại. Tác vụ
  cũ chỉ bị dừng và tắt, không bị xóa; muốn quay lại thì ngừng quản lý interface ở trang này rồi bật lại tác vụ.
- **Sang Controller mới, đổi IP và khóa**: chọn "Tạo interface mới" và xin duyệt. Tunnel cũ vẫn chạy trong lúc đó. Khi interface mới đồng bộ
  tốt, bấm "Tắt tunnel cũ". Bấm "Bật lại" nếu cần quay về. Thiết bị phải dùng config từ Controller mới.

Tunnel có địa chỉ `/32` được thêm route riêng cho từng thiết bị, như agent cũ.

Test: `python -m unittest discover tests` (không thay đổi gì trên máy).

## Chỉ làm client

Trên trang của agent chọn **Chỉ làm client** (hoặc tạo gói client ở Controller). Máy tự thêm các peer theo Controller, không chia sẻ mạng của nó.
Đang chạy gateway thì bấm **Chuyển sang client**; đổi ngược lại cũng được. Cần VPS bản 94.
