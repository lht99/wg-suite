# Bảo mật

## Báo lỗi bảo mật

Nếu bạn phát hiện lỗ hổng, xin **đừng mở issue công khai**. Hãy dùng mục
*Security advisories* của GitHub (Report a vulnerability) trong kho này, hoặc liên hệ riêng người bảo trì.
Vui lòng kèm: cách tái hiện, phiên bản, và ảnh hưởng. Tôi cố gắng phản hồi trong vài ngày.

## Phiên bản được hỗ trợ

Chỉ bản mới nhất được hỗ trợ. **Từ bản 126, Controller chỉ nhận agent 126** — hãy nâng Controller và mọi agent
trong cùng một đợt (máy còn bản cũ mất đồng bộ tới khi nâng). Các bản sau 126 lại chạy được với bản ngay trước nó.

## Phạm vi và thiết kế

- **Kênh đồng bộ (TCP)**: lệnh của agent được ký (HMAC theo khóa phiên). Từ bản **126** nội dung được **mã hóa
  bắt buộc** — mọi lệnh sau bước kết nạp, kể cả đăng ký, đều niêm phong bằng khóa chung (chỉ bước kết nạp ban đầu,
  vốn là trao khóa, đi ngoài). Controller từ chối mọi gói bản rõ (trừ kết nạp) và agent không bao giờ rơi về bản rõ,
  nên **không còn hạ cấp được** như các bản 122–125 (lúc đó mã hóa chỉ là tùy chọn có thương lượng). Dù vậy đây là
  mã hóa dùng thư viện chuẩn (để agent Windows chạy được) chứ không phải TLS; nếu mở Controller ra Internet nên vẫn
  đặt sau một lớp đã xác thực (ví dụ HTTPS/Cloudflare Tunnel). Từ bản **128** mỗi phiên có **khóa phù du
  (forward secrecy)**: lúc kết nạp hai bên trao đổi một khóa x25519 tạm thời (được khóa dài hạn xác thực) và lấy khóa
  phiên từ đó, nên nếu sau này khóa dài hạn bị lộ cũng không giải mã được lưu lượng của các phiên đã ghi trước đó.
  Nếu gặp Controller cũ (trước 128) thì lùi về dùng khóa dài hạn, có ghi log, và không lùi khi bắt tay đã bắt đầu.
- **Trang quản trị (web)**: cookie `HttpOnly; SameSite=Strict` (thêm `Secure` khi chạy HTTPS), chặn DNS-rebinding
  bằng danh sách host, chặn CSRF bằng header `X-Admin-Request`, khóa IP 60 giây sau 5 lần sai mật khẩu.
  Nếu mở trang ra Internet, hãy đặt sau HTTPS (ví dụ Cloudflare Tunnel).
- **Chỉ IPv4**: toàn hệ thống dùng IPv4; chưa hỗ trợ IPv6.
- **Container chạy quyền root**: cần để tạo và quản lý interface WireGuard trên VPS (wg-quick, ip, nftables,
  cần NET_ADMIN). Chỉ mở cổng đồng bộ và (tùy chọn) cổng web quản trị.
- **Khóa riêng không bao giờ được ghi** vào log, thông báo lỗi hay câu trả lời API.

## Beta149.1

Image beta được ký theo digest trong workflow và gói nguồn có checksum SHA-256.
Khi triển khai, nên pin digest image thay vì chỉ dùng tag. Không gửi khóa, token,
mật khẩu hoặc mã cài đặt vào log.
