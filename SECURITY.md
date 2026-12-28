# Bảo mật

## Báo lỗi bảo mật

Nếu bạn phát hiện lỗ hổng, xin **đừng mở issue công khai**. Hãy dùng mục
*Security advisories* của GitHub (Report a vulnerability) trong kho này, hoặc liên hệ riêng người bảo trì.
Vui lòng kèm: cách tái hiện, phiên bản, và ảnh hưởng. Tôi cố gắng phản hồi trong vài ngày.

## Phiên bản được hỗ trợ

Chỉ bản mới nhất được hỗ trợ. Controller, NAS và Windows nâng cấp vào lúc khác nhau, nên mỗi bản
chạy được với **bản ngay trước nó** (ví dụ 122 với 121); hãy nâng cấp tuần tự, đừng nhảy cách nhiều bản.

## Phạm vi và thiết kế

- **Kênh đồng bộ (TCP)**: lệnh của agent được ký (HMAC theo khóa phiên). Từ bản 122, nội dung còn được
  **mã hóa** khi cả hai đầu ở bản hỗ trợ (thương lượng tự động; bản cũ dùng bản rõ như trước để vẫn tương thích).
  Mã hóa này **chống nghe lén thụ động**. Việc bật mã hóa được thương lượng bằng một cờ trong câu trả lời đăng ký
  (dạng bản rõ để tương thích ngược), nên kẻ tấn công **chủ động** chen giữa và sửa được gói tin về lý thuyết có thể
  ép hai bên quay về bản rõ. Nếu lo ngại điều này, hãy đưa kênh đồng bộ qua một lớp đã xác thực (ví dụ đặt Controller
  sau HTTPS/Cloudflare Tunnel, hoặc chỉ cho agent nối tới qua đường tin cậy).
- **Trang quản trị (web)**: cookie `HttpOnly; SameSite=Strict` (thêm `Secure` khi chạy HTTPS), chặn DNS-rebinding
  bằng danh sách host, chặn CSRF bằng header `X-Admin-Request`, khóa IP 60 giây sau 5 lần sai mật khẩu.
  Nếu mở trang ra Internet, hãy đặt sau HTTPS (ví dụ Cloudflare Tunnel).
- **Chỉ IPv4**: toàn hệ thống dùng IPv4; chưa hỗ trợ IPv6.
- **Container chạy quyền root**: cần để tạo và quản lý interface WireGuard trên VPS (wg-quick, ip, nftables,
  cần NET_ADMIN). Chỉ mở cổng đồng bộ và (tùy chọn) cổng web quản trị.
- **Khóa riêng không bao giờ được ghi** vào log, thông báo lỗi hay câu trả lời API.
