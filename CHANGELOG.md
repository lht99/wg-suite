# Thay đổi

## 151

- Kênh beta theo từng agent Windows, gồm client/gateway/dual, giữ lựa chọn khi đồng bộ.
- DNS cross-process: agent và Controller hiển thị DNS chính, dự phòng, đang dùng, lý do và thời điểm.
- Rate-limit/session/audit và logout giữ an toàn; Windows update phục hồi `app.old` khi exchange lỗi.
- Rollback về 150 dùng image `lht99/wg-suite:150`.

## beta151.1

- Kênh beta theo từng agent Windows được truyền đầy đủ qua client/gateway update; bật/tắt có hiệu lực khi đăng ký lại.
- Agent và Controller hiển thị DNS đang dùng, lý do và thời điểm từ report đã xác thực; agent cũ hiện chưa rõ.
- Windows update xóa `ready.json` có retry và tự phục hồi `app.old` khi chương trình mới thiếu/hỏng.
- Rollback về 150 dùng image `lht99/wg-suite:150`.

## 150

- Controller có công tắc kênh beta riêng cho từng agent Windows; agent cũ/NAS không hiện công tắc.
- Agent hiển thị DNS chính, DNS dự phòng, DNS đang dùng và lý do; Controller nhận trạng thái DNS đã xác thực.
- Rollback về 149 dùng image `lht99/wg-suite:149`.

## beta150.1

- Controller có công tắc kênh beta riêng cho từng agent Windows; agent cũ/NAS không hiện công tắc.
- Agent hiển thị DNS chính, DNS dự phòng, DNS đang dùng và lý do chuyển; Controller nhận trạng thái DNS đã xác thực.
- Rollback về 149 dùng image `lht99/wg-suite:149`.

## 149

- DNS dự phòng có đo thật, tự chuyển/hồi phục có hysteresis và hiển thị trạng thái; cấu hình cũ một DNS vẫn tương thích.
- Agent Windows có thể nhận kênh beta theo từng máy khi quản trị viên bật; mặc định vẫn giữ kênh stable.
- Bản vá ổn định hóa audit sau đổi mật khẩu; rollback về 148 dùng image `lht99/wg-suite:148`.

## beta149.5

- Bản vá ổn định hóa kiểm tra audit hệ thống sau thao tác đổi mật khẩu; chờ dữ liệu audit ghi xong thay vì đọc đua.
- Giữ nguyên DNS dự phòng có trạng thái và kênh beta riêng theo beta149.4.
- Rollback về 148 dùng image `lht99/wg-suite:148`.

## beta149.4

- DNS dự phòng có đo thật, chuyển/hồi phục có hysteresis và trạng thái hiển thị.
- Agent Windows được chọn kênh beta riêng; mặc định vẫn chỉ nhận stable.
- Rollback về 148 dùng image `lht99/wg-suite:148`.

## beta149.3

- DNS chính và dự phòng theo gateway đang dùng; QR/config ghi cả hai, client tự thử DNS dự phòng khi DNS chính không trả lời.
- Dữ liệu DNS cũ một địa chỉ vẫn đọc được; rollback về 148 dùng image `lht99/wg-suite:148`.

## beta149.2

- Bản vá duy trì phiên hiện tại khi xoay epoch 2FA; các phiên sao chép vẫn bị thu hồi.
- Rollback về 148: dùng image `lht99/wg-suite:148`.

## beta149.1

- Thu hồi session agent/Controller bằng `session_epoch` khi logout, đổi mật khẩu hoặc đổi 2FA.
- Rate-limit web theo visitor và endpoint, trả JSON `429` kèm `Retry-After`.
- Audit export JSON/CSV lọc khóa, token, mật khẩu và mã nhạy cảm.
- Workflow ký digest image bằng cosign và phát hành checksum gói nguồn.
- `own_keys` cảnh báo khi còn máy dùng khóa chung và gợi ý chuyển `only` khi fleet sẵn sàng.
- Chưa kiểm chứng mạng WireGuard thật; rollback về bản chính thức 148.

## 147

- Sửa Safari qua Cloudflare: API trả JSON tiếng Việt khi bị chặn hoặc lỗi, guide và giao diện cài đặt xử lý phản hồi bất ngờ; tải backup/gói Windows nhị phân đúng cách.
- Duyệt agent/gateway có interface sẵn tự bảo đảm peer trên đúng interface Controller, lưu `issued_peers`, tôn trọng conflict, denial và assignment disabled.
- Harness tương thích baseline 146 dùng đúng route one-port; tăng retry file trạng thái Windows khi chuyển Controller/VPS.
- Rollback về 146 bằng image `lht99/wg-suite:146` và bộ cài Windows 146.

## beta147.3

- Tăng thời gian chờ thay file trạng thái trên Windows để tránh lỗi `PermissionError` ngẫu nhiên khi chuyển Controller/VPS.
- Beta thay thế `beta147.2`, quay lui về bản chính thức 146.

## beta147.2

- Sửa harness tương thích để agent/controller bản 146 dùng đúng tiền tố `/agent` và `/controller` trong kịch bản one-port; bản cũ hơn vẫn giữ đường dẫn cũ.
- Beta thay thế `beta147.1`, quay lui về bản chính thức 146.

## beta147.1

- Sửa Safari qua Cloudflare: lỗi Origin/API và phản hồi HTML bất ngờ trả JSON tiếng Việt; guide, giao diện cài đặt và API interface con xử lý lỗi an toàn. Tải backup và gói Windows vẫn đọc file nhị phân đúng cách.
- Duyệt lại gateway có interface sẵn: Controller tự bảo đảm peer và `issued_peers`, dùng đúng interface, không ghi đè peer xung đột; `grant_all` tôn trọng denial và assignment disabled.
- Beta cần Tuấn kiểm tra máy thật: Safari qua Cloudflare Tunnel, tải backup/gói Windows, duyệt agent có interface sẵn và khởi động lại interface/container.
- Quay lui về bản chính thức 146 bằng image `lht99/wg-suite:146` và bộ cài Windows 146.

## 146

- Gom web agent qua một cổng với `/agent/`, `/agent/i/<interface>/` và `/guide`.
- Controller dùng `/controller/`, còn Cloudflare Tunnel dùng một hostname và một upstream.
- Cổng cũ mặc định đóng. Có thể quay về bản 144 sau khi sao lưu trạng thái.

## beta146.2

- Sửa kiểm thử chuyển tiếp cổng trong bản 145 và chọn đúng bản ổn định 144 khi kiểm thử nâng cấp.

## beta146.1

- Controller dùng một cổng web với tiền tố /controller/, Hướng dẫn tại /guide. Cloudflare Tunnel dùng một hostname và một upstream.
- Cookie quản trị giới hạn tại /controller. Đường dẫn cũ chuyển tiếp trong một bản, gồm link chia sẻ đã gửi.
- Healthcheck dùng /controller/ready. Đồng bộ và WireGuard giữ cổng riêng.
- Sao lưu trạng thái trước khi quay về bản 144.


## beta145.2

- Sửa chờ đồng bộ và tăng thời gian lấy mẫu trong kiểm thử hệ thống.

## beta145.1

- Agent dùng một cổng web tại /agent/, /agent/i/<interface>/ và /guide. API, SSE và tải file đi qua cùng cổng.
- Cloudflare Tunnel dùng một hostname và một upstream. Cookie dùng chung trong /agent, kiểm tra Host và Origin.
- Cổng cũ mặc định đóng. Quản trị viên có thể bật WEB_LEGACY_PORTS=1 để chuyển tiếp relay tạm thời trong bản 145.
- Quay về image hoặc bộ cài 144 sau khi sao lưu trạng thái.

- Agent dùng một cổng web cho quản lý, interface và Hướng dẫn. Cloudflare Tunnel dùng một hostname và một upstream.
- Cổng interface cũ mặc định đóng. Đặt WEB_LEGACY_PORTS=1 để bật chuyển tiếp tạm thời trong bản 145.

## beta144.3

- Controller phân phối endpoint theo bắt tay VPS, sau đó P2P qua agent có quyền. LAN chỉ dùng khi cùng mạng, DDNS là dự phòng và relay là đường cuối.
- Tab Thiết bị không hiện nguồn endpoint. Xem nguồn và tuổi trong chi tiết Chẩn đoán route.
- Đèn lưu lượng nháy khi RX và TX đều tăng trong cửa sổ trượt 15 giây. Không đòi tốc độ bằng nhau. Khi còn lưu lượng hai chiều, đèn tiếp tục nháy. Tốc độ cao nháy nhanh và sáng hơn.
- Quay về image `lht99/wg-suite:143` hoặc bộ cài Windows 143; sao lưu trạng thái trước khi nâng cấp.

## beta144.2

- Controller phân phối endpoint theo bắt tay VPS, sau đó P2P qua agent có quyền. LAN chỉ dùng khi cùng mạng, DDNS là dự phòng; relay là đường cuối.
- Tab Thiết bị không hiện nguồn endpoint. Xem nguồn và tuổi trong chi tiết Chẩn đoán route.
- Chưa kiểm chứng điện thoại QR tĩnh punch trực tiếp qua NAT trên mạng WireGuard thật.
- Quay về image `lht99/wg-suite:143` hoặc bộ cài Windows 143; sao lưu trạng thái trước khi nâng cấp.

## beta144.1

- Controller cấp endpoint công khai theo bắt tay VPS mới nhất, rồi bằng chứng P2P từ agent có quyền. Chỉ cấp cho peer được phép; LAN chỉ dùng khi xác nhận cùng mạng.
- Giữ endpoint roaming còn hoạt động, hiển thị nguồn và tuổi endpoint trong chẩn đoán. QR tĩnh, fallback và đồng bộ giữ nguyên.
- Chưa kiểm chứng WireGuard trên mạng thật. Quay về image `lht99/wg-suite:143` hoặc bộ cài Windows 143; sao lưu trạng thái trước khi nâng cấp.

## 143

- Đèn kết nối dùng bằng chứng trong 45 giây từ bắt tay, lưu lượng hai chiều, ping peer hoặc Internet qua đúng gateway. Ping mỗi 10 giây khi có bằng chứng, thăm dò mỗi 60 giây khi mất kết nối.
- Đèn traffic độc lập, chỉ nháy khi RX và TX cùng tăng trong mẫu mới.
- Quay về 142 bằng image `lht99/wg-suite:142` cho Controller và NAS hoặc bộ cài Windows 142. Sao lưu trạng thái trước khi nâng phiên bản.

## beta143.1

- Đèn kết nối dùng bằng chứng trong 45 giây từ bắt tay, lưu lượng hai chiều, ping peer hoặc Internet qua đúng gateway. Ping mỗi 10 giây khi có bằng chứng, thăm dò mỗi 60 giây khi mất kết nối.
- Đèn traffic độc lập, chỉ nháy khi RX và TX cùng tăng trong mẫu mới.
- Quay về 142 bằng image `lht99/wg-suite:142` cho Controller và NAS hoặc bộ cài Windows 142. Sao lưu trạng thái trước khi nâng phiên bản.

## 142

- Đèn handshake chỉ sáng khi lần bắt tay gần nhất trong 30 giây. Quá ngưỡng, đèn tắt, ô ping hiện dấu - và không xếp lượt ping mới.
- Đèn traffic chỉ nháy khi cả RX và TX cùng tăng. Lưu lượng một chiều không làm đèn sáng.
- Quay về 141 bằng image `lht99/wg-suite:141` cho Controller và NAS hoặc bộ cài Windows 141. Sao lưu trạng thái trước khi nâng phiên bản.

## beta142.1

- Đèn handshake chỉ sáng khi lần bắt tay gần nhất trong 30 giây. Quá ngưỡng, đèn tắt, ô ping hiện dấu - và không xếp lượt ping mới.
- Đèn traffic chỉ nháy khi cả RX và TX cùng tăng. Lưu lượng một chiều không làm đèn sáng.
- Quay về 141 bằng image `lht99/wg-suite:141` cho Controller và NAS hoặc bộ cài Windows 141. Sao lưu trạng thái trước khi nâng phiên bản.

## 141

- Ô ping cạnh đèn kết nối hiện ms nguyên tối đa 999 khi đèn sáng. Khi đèn tắt, ô chỉ hiện dấu - và xóa số đo cũ. Ô căn giữa, giữ nguyên chiều rộng khi số thay đổi.
- Quay về 140 bằng image `lht99/wg-suite:140` cho Controller và NAS hoặc bộ cài Windows 140. Sao lưu trạng thái trước khi nâng phiên bản.

## beta141.1

- Ô ping cạnh đèn kết nối hiện ms nguyên tối đa 999 khi đèn sáng. Khi đèn tắt, ô chỉ hiện dấu - và xóa số đo cũ. Ô căn giữa, giữ nguyên chiều rộng khi số thay đổi.
- Quay về 140 bằng image `lht99/wg-suite:140` cho Controller và NAS hoặc bộ cài Windows 140. Sao lưu trạng thái trước khi nâng phiên bản.

## 140

- Giữ TCP đồng bộ trên đường trực tiếp và qua địa chỉ VPS, có nhịp tim và nối lại theo phiên bản đã áp dụng. Relay qua node phụ giữ giao thức cũ. Hai đầu hỗ trợ thì dùng `sync_v=2`; agent cũ vẫn đồng bộ theo giao thức cũ.
- Đèn lưu lượng sáng nền khi có bắt tay và nháy theo tổng RX+TX. Đèn bắt tay hiển thị riêng.
- Chưa kiểm chứng trên mạng WireGuard thật.
- Quay về 139 bằng cách ghim image `lht99/wg-suite:139` cho Controller và NAS, dựng lại container với cấu hình và ổ dữ liệu đã sao lưu, rồi dùng bộ cài Windows 139 nếu cần hạ agent Windows. Sao lưu trạng thái trước khi thử beta.

## beta140.1

- Giữ TCP đồng bộ trên đường trực tiếp và qua địa chỉ VPS, có nhịp tim và nối lại theo phiên bản đã áp dụng. Relay qua node phụ giữ giao thức cũ. Hai đầu hỗ trợ thì dùng `sync_v=2`; agent cũ vẫn đồng bộ theo giao thức cũ.
- Đèn lưu lượng sáng nền khi có bắt tay và nháy theo tổng RX+TX. Đèn bắt tay hiển thị riêng.
- Chưa kiểm chứng trên mạng WireGuard thật.
- Quay về 139 bằng cách ghim image `lht99/wg-suite:139` cho Controller và NAS, dựng lại container với cấu hình và ổ dữ liệu đã sao lưu, rồi dùng bộ cài Windows 139 nếu cần hạ agent Windows. Sao lưu trạng thái trước khi thử beta.

## 139

- Thêm gateway dự phòng được cấp quyền riêng. Luôn ưu tiên gateway chính, sau đó chọn gateway còn Internet có ping thấp nhất; VPS là đường cuối. Tự quay về khi gateway chính ổn định.
- Chọn đường sync qua node VPN theo đồ thị P2P được xác thực, còn mới và đúng quyền. Hiện node, cạnh, độ trễ và lịch sử đổi đường trong trang quản trị.
- Bỏ tùy chọn Giảm chuyển động. Tín hiệu ping, nút đích và đèn lưu lượng luôn chạy trên điện thoại và máy tính.
- Hai bản thử beta139.1 và beta139.2 đã qua CI. Cần kiểm tra thêm trên mạng WireGuard thực tế của từng nơi.

## beta139.2

- Chọn node đồng bộ dự phòng theo liên kết P2P được hai đầu xác nhận, còn mới và đúng quyền. Thử node kế tiếp khi đường dự phòng hỏng.
- Hiện trạng thái node, cạnh P2P, độ trễ và thời điểm đo trong trang chẩn đoán.
- Bỏ tùy chọn Giảm chuyển động. Tín hiệu ping, nút đích và đèn lưu lượng luôn hiển thị trên điện thoại và máy tính.
- Chưa kiểm chứng trên mạng WireGuard thật.

## beta139.1

- Khi bật tự chuyển, ưu tiên gateway chính. Nếu mất kết nối hoặc Internet liên tiếp, thử gateway dự phòng đã cấp quyền theo ping thấp nhất; VPS là đường cuối.
- Kiểm tra Internet qua từng gateway, giữ đường chính để dò hồi phục và hiển thị lý do chuyển. QR tĩnh giữ nguyên hành vi.
- Chưa kiểm chứng trên mạng WireGuard thật.

## 138

- Phát hành chính thức các cải tiến chẩn đoán Ping, Trace riêng và giao diện theo máy nguồn.
- Hiển thị độ trễ, mất gói, handshake, lưu lượng RX/TX và IP công khai còn mới.
- Bổ sung đường sync dự phòng và nhật ký kết nối. Kiểm thử mạng WireGuard thật vẫn cần thực hiện trên từng môi trường.

## beta138.9

- Đèn RX/TX nháy theo tốc độ khi một trong hai chiều tăng. Giữ kết quả Ping cũ khi đang đo lượt mới.
- Cập nhật đèn và nhãn tại chỗ, giữ riêng trạng thái handshake và tín hiệu lưu lượng.

## beta138.8

- Tốc độ và độ sáng tín hiệu Ping theo độ trễ đo được. Tab Thiết bị đo các kết nối đang sáng đèn, gồm agent tới Controller.
- Dòng IP công khai hiện địa chỉ khi còn kết nối.

## beta138.7

- Trace riêng tới một IP VPN được cấp quyền hoặc IP công khai, tối đa 20 chặng. Giữ nguyên vòng Ping peer.
- Tab Thiết bị đo Ping từ gateway mỗi 10 giây khi đang mở. Hiện IP công khai và giờ bắt tay khi WireGuard còn thấy kết nối.
- Cập nhật Controller và agent để dùng tính năng mới. Chưa kiểm chứng trên mạng WireGuard thật.

## beta138.6

- Ping tối đa 12 đích song song mỗi nguồn, giãn nhịp gửi gói. Hiện phản hồi đầu tiên, sau đó chốt trung bình và mất gói sau 4 lần thử.
- Sơ đồ giữ nguyên nút và cạnh trong lúc đo, hiển thị trạng thái gửi việc và đang ping. Nâng cả Controller và agent để dùng chế độ mới.
- Chưa kiểm chứng trên mạng WireGuard thật.

## beta138.5

- Sửa lỗi **Thiếu lệnh Ping** ở mọi đích khi đo từ NAS. Image dùng chung cho NAS và Controller đã có `iputils-ping`. Quá trình dựng image sẽ dừng nếu `ping -V` thất bại.
- Cập nhật Controller trước, sau đó cập nhật container NAS và tạo lượt đo mới. Chưa kiểm chứng trên mạng WireGuard thật.

## beta138.4

- Chỉ đo Ping từ máy nguồn được chọn tới các đích được cấp quyền trong dải VPN hiện tại và hai đích Internet. Bỏ đo toàn mạng và Tracert.
- Sơ đồ giữ vị trí nút trong vòng đo, hiện độ trễ hoặc mất gói trên cạnh. Chi tiết đường đi chỉ hiện khi bấm cạnh. Giữ tín hiệu theo lượt đo và tùy chọn giảm chuyển động.
- **Chưa kiểm chứng trên mạng WireGuard thật.** Xem checklist và cách quay lui trong TESTING.md.

## beta138.3

- Chẩn đoán mới chỉ đo Ping. Sơ đồ theo máy nguồn và ma trận hiện độ trễ, mất gói, trạng thái từng cặp và tín hiệu theo lượt đo. Có tùy chọn giảm chuyển động.
- Giữ đường trực tiếp, ước lượng qua Controller, sync relay và nhật ký kết nối. Máy beta có thể tự lên beta mới; máy chính thức chỉ tự lên bản chính thức.
- Giới hạn 4 phép đo đồng thời mỗi nguồn, 8 việc toàn hệ thống. Giảm ghi SQLite khi long-poll và báo rõ máy cần nâng agent.
- **Chưa kiểm chứng trên mạng WireGuard thật.** Xem checklist và cách quay lui trong TESTING.md.

## beta138.2

- Thêm đường sync dự phòng qua node VPN đủ điều kiện, chuyển khung mã hóa một chặng và ghi lịch sử mất, nối lại, đổi đường.
- Hiển thị đường sync và nhật ký trên Controller và agent. **Chưa kiểm chứng trên mạng WireGuard thật.** Xem checklist và cách quay lui trong TESTING.md.
- Cải thiện sơ đồ theo máy nguồn, hiển thị đường trực tiếp và đường qua Controller, tín hiệu đo và độ trễ từng chặng.

## beta138.1 — chưa phát hành

- Thêm thẻ độ trễ trung bình, p95, mất gói, cặp chậm nhất, màu cạnh và máy nghi nghẽn. Có thể bấm để lọc ma trận và sơ đồ.
- Bản thử dùng image `beta138.1` và tag `beta` riêng khi được phép phát hành. Không cập nhật `latest`. Agent ổn định tiếp tục thấy phiên bản đồng bộ 137.
- **Chưa kiểm chứng trên mạng WireGuard thật.** Cần hoàn thành checklist trong TESTING.md trước khi mở rộng sử dụng.

- Thêm mục **Chẩn đoán route** trên Controller với ma trận, sơ đồ toàn mạng, chi tiết Ping và Tracert, so sánh hai vòng gần nhất.
- Agent hỗ trợ tự nhận việc qua kênh đồng bộ mã hóa. Peer WireGuard thuần chỉ làm đích. Máy chưa hỗ trợ không được xếp việc.
- Đánh dấu mất gói, độ trễ cao và các dấu hiệu đường trực tiếp hỏng hoặc đường về lệch. Khi thiếu dữ liệu, trang báo chưa xác định.

## 137

> **Tương thích với 136** — chỉ đổi hiển thị trên Controller, không đổi giao thức đồng bộ. Chạy được với agent bản cũ.

- **Controller · Thiết bị:** khi gateway (NAS) offline (quá 30 giây không báo cáo), cột "đi qua NAS" **không còn hiện "agent đang mất kết nối"** cho từng thiết bị đi qua gateway đó, tránh tràn thông báo khi nhiều gateway cùng mất kết nối. Trạng thái offline của gateway vẫn hiện như cũ; việc tự chuyển Internet qua VPS (failover) không đổi.

## 136

> **Tương thích với 135** — chỉ gia cố, không đổi giao thức đồng bộ. Chạy được với Controller và agent bản cũ.

- **Tự cập nhật bền hơn:** nếu một lần tải/cài gặp trục trặc tạm thời, agent **tự thử lại sau 15 phút** thay vì kẹt tới khi khởi động lại (trước đây phải bấm cập nhật tay). Bản đã từng cài hỏng và tự quay lui thì vẫn bỏ qua để không lặp.
- **Ghi file an toàn hơn trên Windows:** `tls.py` và `sync_diagnostics.py` dùng cơ chế thử lại khi thay file (chống `PermissionError` lúc antivirus hoặc tiến trình khác đang giữ file).

## 135

> **Tương thích với 134** — chỉ đổi cách phục vụ trang agent, không đổi giao thức đồng bộ. Chạy được với Controller và agent bản cũ.

- **Trang "Hướng dẫn" của agent mở ngay trên cùng port** đang xem, không còn nhảy sang port khác. Tiến trình từng interface tự chuyển tiếp `/guide`, `/guide.js`, `/api/guide` từ trang quản lý qua loopback.

## 134

> **Tương thích với 133** — chỉ đổi giao diện, không đổi giao thức đồng bộ. Chạy được với Controller và agent bản cũ.

- **Trang agent rộng bằng chế độ gateway** (1120px) và xếp 2 cột trên màn rộng cho dễ nhìn; màn hẹp tự xếp về 1 cột.
- **Bảng kết nối cố định bề rộng cột** nên số liệu cập nhật mỗi giây không làm nhảy ô; thêm responsive cho nhiều cỡ màn.
- **Thanh menu gom theo thân trang**, không còn trải sát mép màn hình.
- **Bỏ ô "Khóa riêng cho từng gateway"** trong Controller (các máy đều đã dùng khóa riêng) cùng endpoint không còn dùng tới.

## 133

> **Tương thích với 132** — chỉ đổi giao diện trang agent, không đổi giao thức đồng bộ. Chạy được với Controller và agent bản cũ.

- **Thiết kế lại bố cục trang agent** cho dễ đọc: mỗi máy là một thẻ chia khối — trạng thái (đèn màu) và nút chính ở trên cùng, rồi KẾT NỐI, PHIÊN BẢN, DANH SÁCH KẾT NỐI, ROUTE THỦ CÔNG; các nút ít dùng gom vào "Khác".
- **Bảng kết nối có đèn LED** như trang thống kê của gateway: xám = mất kết nối, xanh = đã kết nối, xanh nháy = đang truyền dữ liệu.
- **Đèn nháy theo tốc độ** — truyền càng nhanh đèn nháy càng nhanh; áp cho cả trang agent lẫn trang thống kê gateway.

## 132

> **Tương thích với 131** — thêm tính năng, không đổi giao thức đồng bộ. Trường và lệnh mới đều được bên cũ bỏ qua: client bản này chạy được với Controller cũ (khi đó chưa tự cập nhật, chưa hiện bản Controller), và client cũ chạy được với Controller bản này.

- **Máy chỉ-làm-client tự cập nhật như gateway.** Client tải gói Windows đã ký từ Controller bằng **khóa riêng của chính nó** (lệnh mới `client_update_v1`, chữ ký buộc từng phần vào câu hỏi). Trang agent có nút **Cập nhật** khi có bản mới và công tắc **Tự cập nhật khi VPS có bản mới**.
- **Controller hiện phiên bản của máy chỉ-làm-client**, kèm loại máy (Windows/NAS). Máy chỉ dùng config WireGuard sẵn (không cài agent) hiện **"đang dùng wg gốc"**.
- **Trang client hiện phiên bản Controller** đang chạy.
- **Trang agent gọn hơn:** gộp tiêu đề và menu trên cùng về một thanh; danh sách kết nối thành bảng nhỏ có đèn báo bắt tay; cảnh báo route thủ công bị hỏng (peer mất quyền) rõ hơn; khi bật "luôn đưa Internet qua VPS" thì mục tự-chuyển-khi-mất-kết-nối được làm mờ vì đã luôn đi qua VPS.
- **Giới thiệu:** đưa phần "Dự án & mã nguồn" lên đầu trang.
- **Gia cố bảo mật:** web agent từ chối thẳng request bị trình duyệt đánh dấu cross-site, thêm một lớp trên `X-Setup` và cookie `SameSite=Strict`.

## 131

> **Tương thích với 130** — thêm tính năng, không đổi giao thức đồng bộ. Agent client bản này chạy được với Controller cũ; riêng tùy chọn "Internet qua VPS" cần Controller bản này.

- **Route thủ công theo IP cho máy chỉ-làm-client.** Trên trang agent, máy client có thể tự thêm route tới một IP/dải qua một gateway đang có, ví dụ để một dịch vụ đi qua đúng nhà. Route **lưu tại máy** nên đồng bộ từ Controller không xóa mất; chỉ chọn được trong các peer Controller đã cấp quyền, chọn peer không có quyền thì báo rõ. Không cho trùng mạng VPN (nên cũng không tự mở full-tunnel qua đường này).
- **Đổi cổng WireGuard của client, ngay tại agent.** Đặt cổng lắng nghe cố định (1024–65535), hoặc để trống cho WireGuard tự chọn. Chỉ đặt tại máy, Controller không ép cổng này.
- **Controller: tùy chọn "Luôn đưa Internet qua VPS thay vì gateway".** Bật/tắt tay cho từng thiết bị: toàn bộ Internet (`0.0.0.0/0`) đi qua VPS thay vì qua gateway, kể cả khi gateway vẫn có Internet; mạng nhà sau gateway vẫn đi qua gateway. Khác với tự chuyển khi mất kết nối (failover) — đây là lựa chọn thủ công. Tiện thể sửa luôn: cờ failover nay được giữ đúng khi mở thiết bị ra sửa.
- **Giới thiệu có mục "Dự án & mã nguồn"** với liên kết tới GitHub và Docker Hub của dự án.
- **Hướng dẫn bảo vệ web quản trị bằng Cloudflare Access** (ngắn trong app, chi tiết trong README): đặt một lớp đăng nhập trước trang mà không phải mở thêm cổng ra Internet.

## 130

> **Tương thích với 129** — chỉ sửa hiển thị và luồng cài đặt trên máy Windows/NAS, không đổi giao thức, không phải nâng cả đợt.

- **Trang máy chỉ-làm-client không còn báo nhầm "chưa kết nối Controller".** Kiểm tra nhanh trước đây chỉ tính interface có cổng lắng nghe (kiểu gateway) nên bỏ sót interface kiểu client (nối ra VPS, không mở cổng), báo đỏ dù máy vẫn đang đồng bộ. Nay nhận đúng interface client và hiện trạng thái thật (đang đồng bộ / đang kết nối / đã tắt VPN…).
- **Trang client hiện đèn kết nối từng peer.** Danh sách peer (VPS, gateway, và peer đang liên lạc) hiện thẳng ra kèm đèn bắt tay và tốc độ trực tiếp, thay vì giấu trong mục thu gọn — giống trang Tổng quan của gateway.
- **Tự dọn dấu vết tunnel cũ khi cài, khỏi phải khởi động lại.** Khi dải VPN trùng với một card WireGuard **mồ côi** (tunnel đã gỡ nhưng còn sót địa chỉ), agent tự gỡ dịch vụ sót và giải phóng dải rồi cài tiếp. Tunnel **đang chạy** thì không đụng tới (vẫn báo bạn tự Deactivate). Trường hợp card ma không còn dịch vụ, thông báo nói rõ cần khởi động lại.
- **Cài đặt Windows: hết treo im lặng + có log cạnh Install.cmd.** Lúc chờ agent khởi động, cửa sổ cài **in dần log của agent** nên thấy ngay đang làm gì (hoặc vướng ở đâu) thay vì đứng im ~30 giây. File log cài đặt nay nằm **ngay thư mục chứa Install.cmd** (`install-log.txt`), không phải đi tìm trong %TEMP%.

## 129

> **Tương thích với 128** — chỉ cần nâng bình thường, không phải nâng cả đợt hay kết nạp lại. Chỉ thêm trường tùy chọn và không đổi nghĩa lệnh cũ; agent 129 chạy với Controller 128 (coi như chưa có quyền failover) và ngược lại.

- **Tự chuyển Internet qua VPS khi mất đường trực tiếp tới gateway (failover).** Máy chỉ-làm-client (agent Windows/NAS) chọn một gateway sau NAT làm đường ra Internet: khi **punch trực tiếp chết** — gateway **không còn lưu lượng** và một **phép thăm dò ra 1.1.1.1/8.8.8.8 qua tunnel** thất bại — máy **tự chuyển 0.0.0.0/0 sang peer VPS** để vẫn có Internet, đồng thời **giữ peer gateway ở /32** (keepalive ngắn) để tiếp tục punch. Khi đường trực tiếp **bắt tay lại được** (có handshake mới, bằng chứng hai chiều) và ổn định một lúc, máy **tự đưa Internet về lại gateway**. Có **thời gian chờ tối thiểu + hysteresis** nên một lần mất gói không gây nhảy đường, và gateway **offline hẳn** thì ở yên trên VPS **không nhảy vòng**.
- **Chỉ failover khi được cấp quyền.** Mỗi thiết bị có cờ **"Tự chuyển Internet qua VPS"** (mặc định **tắt**; giao diện **gợi ý bật** ngay khi chọn gateway sau NAT làm đường Internet). Quyền này đi trong **cấu hình có ký** của client; chương trình **không tự mở quyền mới**. Lệnh chuyển đường do **chính client** quyết định cục bộ, đi trong kênh đồng bộ đã xác thực — **không hạ cấp mã hóa, không gửi bản rõ**. Controller **ghi log** mỗi lần chuyển (đi trực tiếp / tạm qua VPS, kèm lý do và thời điểm).
- **Client tự thăm dò ra Internet.** Để biết đường trực tiếp còn sống hay không, client **mở kết nối ra 1.1.1.1 và 8.8.8.8 (cổng 443)** và hỏi DNS đã cấu hình — việc này vốn đã có từ trước và nay dùng thêm cho failover; nêu ở đây để minh bạch.
- **Thiết bị QR tĩnh không tự failover.** WireGuard tĩnh không chuyển đường theo sức khỏe kết nối, và hai peer không thể cùng giữ 0.0.0.0/0. Trang cấu hình nay **cảnh báo rõ** điều này và hướng dẫn chuyển 0.0.0.0/0 sang VPS thủ công, hoặc dùng máy có agent.
- **Số đo (từ test mô phỏng, chưa kiểm trên CGNAT/symmetric NAT thật):** phát hiện ~9–13 giây (ngưỡng im lặng 9s + một nhịp kiểm 4s + thăm dò); áp đường mới dưới 1 giây (chỉ vài lệnh `wg set`, không phải dựng lại tunnel); quay về gateway sau ~20 giây ổn định kèm một handshake mới.

## 128

> **Tương thích với 127** — chỉ cần nâng bình thường, không phải nâng cả đợt hay kết nạp lại. Nên nâng Controller trước hoặc cùng lúc với agent để bật được các tính năng mới; agent 128 gặp Controller cũ thì tự lùi về cách cũ (có ghi log).

- **Khóa phiên phù du (forward secrecy).** Mỗi lần kết nạp nay chạy thêm một trao đổi **x25519 tạm thời** (được khóa dài hạn xác thực: agent ký yêu cầu, Controller niêm phong trả lời bằng khóa dài hạn), rồi lấy **khóa phiên** từ điểm chung đó thay vì dùng thẳng khóa dài hạn. Nhờ vậy nếu **sau này** khóa dài hạn bị lộ cũng **không giải mã được** lưu lượng của các phiên đã ghi trước đó. Kẻ đứng giữa không thể tráo ephemeral (đổi là sai chữ ký/niêm phong, và điểm chung lệch → phiên không mở được). Agent 128 gặp Controller cũ (trả "unsupported command") thì lùi về cách cũ dùng khóa dài hạn — **có ghi log, không âm thầm**, và không bao giờ lùi khi bắt tay FS đã bắt đầu mà hỏng xác thực (fail-closed). Agent Windows vẫn dùng x25519 thuần (không thêm phụ thuộc).
- **Khung nhị phân cho kênh đồng bộ — nhẹ một nửa.** Từ 128 các lệnh trong phiên có thể đi trong một **khung nhị phân có tiền tố độ dài** thay cho JSON hex, giảm khoảng **một nửa** số byte trên dây (hex làm đôi kích thước). Cùng keystream và MAC như cũ; thương lượng theo khả năng (Controller báo `frame`, agent 127 không có nên vẫn nhận JSON như thường) nên **không phá tương thích**.
- **Đồng bộ theo phiên bản — bỏ gửi lại thừa.** Agent gửi kèm **mã phiên bản** của danh sách nó đang giữ; nếu Controller thấy **không đổi** thì trả một gói **rất nhỏ, có ký** ("unchanged") thay vì gửi lại cả danh sách, và agent dùng lại bản đã có. Khi lệch (hoặc agent cũ không gửi mã) thì vẫn gửi **cả danh sách đầy đủ** — danh sách đầy đủ luôn là nguồn sự thật, nên lệnh xóa peer vẫn tới được cả agent vừa online lại.
- **Gộp nhịp báo cáo trạng thái.** Khi **không có ai** xem trang tốc-độ-trực-tiếp, nhịp báo cáo peer-status rảnh được giãn ra để cắt bớt kết nối TCP ngắn; khi có người xem, cờ `watched` (đi kèm cả gói đồng bộ lẫn gói "unchanged", đều có ký) kéo nhịp về nhanh ngay trong một vòng đồng bộ. Thay đổi cục bộ trên máy vẫn báo ngay, nên bảng thiết bị không bao giờ cũ khi có thay đổi thật.
- **Giãn nhịp vòng chờ dài (long-poll).** Vì lệnh đổi phân quyền do tiến trình admin ghi còn long-poll chạy ở tiến trình con, việc phát hiện thay đổi vẫn phải qua một phép **PRAGMA** rẻ (thấy commit từ mọi tiến trình). Khoảng cách giữa hai lần kiểm nay **giãn dần** trong lúc chờ yên (cắt CPU vòng chờ), và đặt lại ở mỗi vòng nhìn đầy đủ nên độ trễ thực tế vẫn dưới ~0,1 giây.

## 127

> **Tương thích với 126** — chỉ cần nâng bình thường, không phải nâng cả đợt hay kết nạp lại.

- **Thỏa thuận khóa lúc kết nạp dùng thư viện chuẩn trên Controller.** `x25519` nay ưu tiên bản của `cryptography` (viết bằng C, chạy **thời gian cố định**) trên Controller và agent NAS (Docker), thay cho bản Python thuần vốn có thể rò chút thông tin qua **kênh phụ thời gian**; kết quả toán **y hệt** nên kết nạp tương thích nguyên vẹn. Agent Windows không đóng gói thư viện nên **tự dùng bản thuần như cũ** — không đổi hành vi, không thêm phụ thuộc.
- **Sửa đồng bộ qua tunnel khi chờ dài (long-poll).** Trước đây lần chờ dài (~20 giây) qua địa chỉ trong tunnel bị cắt sau 2 giây nên **luôn** rơi về đường công khai; nay tách thời gian **kết nối** (vẫn 2 giây — tunnel chết thì fallback nhanh) khỏi thời gian **đọc** (trọn thời gian chờ), nên long-poll dùng được tunnel mà tunnel đứt vẫn fallback ngay.

## 126

> **Cắt tương thích.** Từ 126, Controller **chỉ nhận agent 126**. Hãy nâng Controller và **mọi** agent trong cùng một đợt; máy còn bản cũ sẽ mất đồng bộ (kèm thông báo nâng cấp) cho tới khi nâng. Đã kết nạp thì chỉ cần nâng, **không** phải kết nạp lại (khóa đăng ký giữ nguyên).

- **Mã hóa toàn bộ kênh đồng bộ.** Trước đây chỉ bước sau đăng ký mới mã hóa; nay **mọi lệnh** (đăng ký, export, backup, chờ, cập nhật, báo cáo, client, chuyển VPS) đều được niêm phong, kể cả bước đăng ký — chỉ bước kết nạp ban đầu (trao khóa) đi ngoài. Controller **từ chối mọi gói bản rõ** (trừ kết nạp) kèm thông báo nâng cấp. Agent **không bao giờ rơi về bản rõ**: thương lượng hỏng thì báo lỗi và thử lại.
- **Đồng bộ ưu tiên qua tunnel.** Khi tunnel sống, agent sync qua địa chỉ trong tunnel; tunnel đứt thì tự rơi về TCP công khai (vẫn mã hóa) để phối hợp dựng lại, không bao giờ rơi về bản rõ. Chạy được cả khi vừa khởi động, tunnel chưa lên.
- **Tự cập nhật từ Controller (agent Windows).** Khi Controller có bản mới hơn, agent Windows tự tải gói (ký + mã hóa) rồi tự cài; nếu bản mới không lên được, bản cũ tự chạy lại (rollback). Có ô **bật/tắt** trên trang agent, mỗi bản chỉ thử một lần, bỏ qua bản từng lỗi. Agent NAS trên Docker vẫn cập nhật thủ công bằng cách đổi `image`.
- **Log Controller theo sự kiện.** Ghi dòng gọn mỗi khi có việc (đăng ký kèm bản, đồng bộ lỗi/hồi phục) thay cho bản thống kê dài; bản thống kê chi tiết chuyển sang bật theo yêu cầu (`WG_SYNC_STATS=1`).
- **Windows**: menu Trợ giúp mở ở tab mới (không mất phiên đăng nhập); trang tự tải lại khi agent lên bản mới (khỏi phải F5); log khởi động ghi rõ đã cài/chạy bản nào; bỏ các câu Linux còn sót trong thông báo (ví dụ gợi ý `sudo iptables`).

## 125

- **Tunnel cũ coi là cổng cố định**: dấu đánh cổng được đảo thành `# wg-suite: autoport`, chỉ ghi khi agent tự sinh cổng. Tunnel tạo từ bản cũ, hoặc cổng do người dùng/Controller đặt (kể cả đã forward trên router), không có dấu này nên được coi là **cố định** — khi cổng bị chiếm agent chỉ báo, không tự đổi. Trước đây (124) tunnel cũ bị coi là tự sinh và có thể bị đổi cổng, phá port-forward.
- **Đổi cổng: kiểm trống trước, đặt trước sau**: `change_port` kiểm `udp_free` **trước** rồi mới đặt trước cổng. Đổi sang cổng đang bị chương trình khác giữ thì bị từ chối ngay, không để lại administered exclusion thừa cho cổng của chương trình kia.
- **Tự chuyển cổng thì ngẫu nhiên thật**: khi cổng tự sinh bị chiếm, cổng mới chọn ngẫu nhiên (không còn ưu tiên quét 51820→ tuần tự), nên hai tunnel cùng phải đổi không đụng nhau và cổng mới không đoán được; lúc tạo tunnel mới vẫn ưu tiên dải quen thuộc.

## 124

- **Đặt trước cổng trước khi dựng, cả khi đổi cổng**: `change_port` (đổi cổng từ trang agent hoặc theo lệnh Controller) nay đặt trước cổng mới **trước** khi tunnel bind, giống `create`. Cổng đặt cố định được giữ ngay, không phải đợi lần khởi động sau.
- **Xác minh khi đặt trước cổng**: `reserve_udp_port` chỉ báo thành công sau khi kiểm tra cổng thật sự có trong vùng đặt chỗ của Windows; đặt trước hỏng thì ghi CẢNH BÁO rõ cổng nào, nhưng không làm hỏng việc đổi cổng (tunnel vẫn chạy, sẽ thử lại lúc khởi động).
- **Cổng bị chiếm thật thì không đụng winnat**: nếu cổng bị một chương trình/tunnel khác giữ (không phải Windows đặt chỗ động): cổng **tự sinh** thì agent tự chuyển sang một cổng trống ngẫu nhiên (đặt trước trước khi bind, mở lại firewall, báo cổng cũ → cổng mới và nhắc sửa port-forward); cổng **người dùng tự đặt** thì giữ nguyên, chỉ báo chương trình nào đang giữ và gợi ý cổng trống để người dùng tự quyết. Không tắt chương trình khác, không dừng winnat.
- **Không lặp vô hạn khi hết cổng**: tìm cổng trống tối đa một số lần rồi báo lỗi rõ ràng. Mọi lệnh dừng dịch vụ đều có `/y` và timeout.
- **README**: thêm mục giải thích các biến môi trường của Docker compose.

## 123

- **Đặt trước cổng ngay khi tạo tunnel**: trước đây cổng chỉ được đặt trước ở lần agent khởi động kế tiếp, nên máy mới tạo tunnel rồi khởi động lại trước đó vẫn có thể bị Windows giành cổng. Nay `create()` đặt trước cổng ngay sau khi dựng.
- **Đòi lại cổng chắc chắn hơn**: `net stop winnat` thêm `/y` và giới hạn thời gian để không bao giờ treo nếu có dịch vụ phụ thuộc; chỉ báo "đã đòi lại" sau khi xác minh cổng thật sự được giải phóng, nếu không thì báo rõ. Một file tunnel hỏng không còn làm dừng việc xử lý các tunnel còn lại.
- **Cấu hình lớn không làm hỏng đồng bộ/sao lưu**: nâng giới hạn kích thước gói (Controller 1 MB, agent 4 MB) để nội dung đã mã hóa — kể cả bản sao lưu — không vượt ngưỡng rồi thất bại lặng lẽ.
- **Controller không sập vì biến môi trường sai**: `WG_SYNC_MAX_PER_SOURCE`/`WG_SYNC_MAX_OPEN` đặt sai dạng số thì dùng mặc định thay vì dừng lúc khởi động.
- **Ghi rõ giới hạn của mã hóa đồng bộ** trong `SECURITY.md`: chống nghe lén thụ động; kẻ chen giữa chủ động về lý thuyết có thể ép về bản rõ, nên đặt Controller sau HTTPS nếu lo ngại.

## 122

- **Mã hóa kênh đồng bộ**: lệnh giữa agent và Controller trước đây có ký nhưng gửi dạng rõ, nên ai nghe lén đường truyền thấy được sơ đồ mạng (peer, endpoint, AllowedIPs, trạng thái khóa/OTP). Nay nội dung được mã hóa bằng khóa phiên chung (chỉ dùng thư viện chuẩn, chạy được cả trên agent Windows). Có thương lượng: Controller 122 báo hỗ trợ, agent 122 mới bật mã hóa; bản 121 vẫn dùng dạng rõ như cũ nên nâng cấp lệch bản vẫn chạy. Đăng ký và kết nạp giữ như cũ (chỉ lộ public key/endpoint).
- **Nới giới hạn kết nối theo IP nguồn**: trước đây tối đa 8 kết nối/IP, nhà hay công ty có nhiều thiết bị sau cùng một NAT dễ bị cắt lặng lẽ. Nay mặc định 64/IP và 256 tổng, chỉnh được qua `WG_SYNC_MAX_PER_SOURCE` và `WG_SYNC_MAX_OPEN`; khi quá tải thì báo lý do rồi mới đóng.
- **Chắc chắn hơn về nguồn gốc bản dựng**: ảnh nền Docker ghim theo digest, thêm `SECURITY.md` và Dependabot (Docker, GitHub Actions). README ghi rõ hệ thống chỉ dùng IPv4. Container vẫn chạy quyền root vì cần quản lý interface WireGuard trên VPS (đã ghi rõ lý do).

## 121

- **Chỉ tạm dừng winnat khi đúng là Windows giữ cổng**: bản 120 cứ cổng không mở được là tạm dừng dịch vụ winnat, kể cả khi cổng bị một tunnel/chương trình thật khác giữ (lúc đó dừng winnat vô ích mà vẫn chớp tắt Internet chia sẻ). Nay agent đọc `excludedportrange` trước: chỉ dừng winnat khi cổng nằm trong vùng Windows đặt chỗ; nếu bị chương trình khác giữ thì chuyển cổng luôn, không đụng winnat.
- **Kiểm tra & sửa cổng wg ngay khi cài (Install.cmd)**: lúc agent khởi động (do cài kích hoạt), nó rà từng tunnel: cổng nào bị Windows giữ thì đòi lại và đặt trước ngay, cổng còn lại cũng đặt trước để lần khởi động sau không bị giành. Cửa sổ cài hiện lại ghi chú về cổng WireGuard nếu có.

## 120

- **Đòi lại cổng khi Windows giữ cả một khối cổng**: bản 119 chỉ đổi sang cổng trống khác, nhưng dịch vụ NAT của Windows đôi khi đặt chỗ nguyên một khối cổng (không còn cổng trống nào để chuyển sang, báo "Không tìm được port UDP trống"). Nay agent đòi lại đúng cổng đang dùng: tạm dừng dịch vụ winnat để nhả khối đặt chỗ, đặt trước cổng cho WireGuard rồi bật winnat lại, nên tunnel giữ nguyên cổng cũ và chạy lại được; chỉ khi vẫn không được mới chuyển sang cổng khác. Internet chia sẻ chớp tắt một giây khi làm việc này.
- **Trang "Tất cả interface" không còn vỡ khi hết cổng gợi ý**: trước đây nếu không tìm được cổng UDP trống để gợi ý thì cả trang báo lỗi quét WireGuard; nay chỉ để trống ô gợi ý, trang vẫn mở.

## 119

- **Agent tự dựng lại tunnel trên cổng mới khi cổng cũ bị kẹt**: sau khi khởi động lại máy, Windows đôi khi giữ sẵn cổng UDP của gateway (dịch vụ NAT/Hyper-V), khiến WireGuard không mở được cổng ("Could not bind socket … Access is denied") và tunnel cứ thử lại hoài. Agent nhận ra cổng không mở được, tự chọn một cổng UDP còn trống, dựng lại WireGuard trên cổng đó rồi báo cổng mới cho Controller. Trên Windows agent còn đặt trước cổng mới (netsh excludedportrange) để lần khởi động sau không bị giành lại. Việc đổi cổng không ảnh hưởng đến đăng nhập/đồng bộ với Controller, và cổng vẫn đổi được từ cả hai phía (Controller ra lệnh hoặc agent tự đổi khi kẹt).
- **Thông báo lỗi quét WireGuard đúng theo máy**: bản Windows không còn hiện câu của Linux ("container … NET_ADMIN"); thay vào đó nói rõ lý do thật và cách khắc phục trên máy Windows.

## 118

- **DDNS cho gateway** (Gateway → Đặt DDNS): QR, file config và link chia sẻ ghi tên này, nên nhà đổi IP không phải quét lại. Không cần chuyển tiếp port. Tên lệch với IP public thật thì mã QR dùng IP đó và cửa sổ QR báo. Agent và gateway không dùng tên này, chúng tự cập nhật IP.
- **Ở nhà vẫn dùng được VPN** khi router không cho quay lại IP public của chính nó: laptop Windows có agent tự nối thẳng tới gateway trong LAN và tự quay lại khi ra ngoài; điện thoại có QR **Trong nhà**.

## 117

- **Cài đặt của agent gom về một chỗ**: port, keepalive, địa chỉ VPS, Remote Desktop, đăng nhập hai lớp và đổi mật khẩu nằm trong tab **Cài đặt**. Máy chỉ làm client bấm **Cài đặt** ở đầu trang.
- **Sửa gì trên agent thì Controller biết**: keepalive, địa chỉ VPS, đăng nhập hai lớp, Remote Desktop và lần đổi mật khẩu hiện ở mục **Gateway** và ghi vào nhật ký. Mật khẩu không được gửi đi.
- Tổng quan của gateway hiện **Bật máy từ xa (WoL)**: các máy nó bật được và lần bật gần nhất.
- Sửa: máy Windows có Hyper-V không gửi được tín hiệu WoL vì card mạng LAN mang tên `vEthernet` bị bỏ qua.
- Sửa: bấm bật hai máy liền nhau trên cùng gateway, máy đầu có thể không được bật.
- Sửa: việc chuyển VPS và một số trạng thái có thể dừng khi file đang bị chương trình khác giữ đúng lúc đọc, ví dụ phần mềm diệt virus trên Windows.

## 116

- Bảng của Controller gọn hơn: mỗi thiết bị chỉ hiện tốc độ và lưu lượng qua gateway ra Internet. Bấm **Xem thêm** để có bảng từng gateway và VPS. Tổng quan chỉ hiện tốc độ và lưu lượng tổng của VPS.
- Số đổi mỗi giây nhưng dòng không còn nhảy hay đổi độ cao; tốc độ không còn chớp về 0 khi trang nối lại.
- Sửa: dòng “Cho phép RDP” dính liền vào dòng phía trên.

## 115

- **Tốc độ và lưu lượng trực tiếp**: Controller và agent tự đẩy số lên trang mỗi giây, có ngay khi mở. Tốc độ tính theo đúng lúc đọc bộ đếm nên không còn nhảy lung tung.
- **Tách bộ đếm VPS và gateway** trên Controller: phần đi qua VPS riêng, phần thiết bị nối thẳng tới NAS hoặc máy Windows riêng. Biểu đồ 30 ngày giữ như cũ.
- **Remote Desktop (RDP) trên agent Windows**, mặc định tắt. Người dùng máy đọc cảnh báo rồi tự bật; agent chỉ mở tường lửa cho dải VPN, tắt thì trả lại như trước. Controller ghi máy nào cho phép RDP. Windows bản Home không dùng được.
- **Chọn gateway cho mã QR**: thiết bị được dùng nhiều gateway thì tạo mã chỉ gồm vài gateway cần dùng. Quyền của thiết bị không đổi.
- Mã QR chứa được 1.732 ký tự, trước đây 666. Vẫn quá dài thì trang ghi rõ nguyên nhân và cách xử lý.
- Cửa sổ QR nói rõ vì sao có thêm dải của máy chủ DNS trong AllowedIPs.
- **Giao diện điện thoại và máy tính bảng**: mỗi thiết bị là một thẻ, không phải kéo ngang; menu hiện đủ.
- Danh sách Thiết bị: mở mục **Khác** thì nút đổi thành **Đóng**.
- Sửa: trên điện thoại, bấm Thiết bị thì trang tự nhảy xuống giữa danh sách, che mất menu và bộ lọc.
- Sửa: trang agent của máy Windows chỉ làm client không hiện tốc độ và tổng lưu lượng.
- Sửa: đổi port hoặc keepalive của agent xong, trang của interface có lúc chưa mở được ngay.
- Sửa: trình duyệt ngắt kết nối giữa chừng không còn ghi một đoạn lỗi dài vào log.

## 114

- **Route thủ công trên agent**: cho một IP hoặc dải mạng đi qua một máy trong VPN, có hiệu lực ngay, không cần Controller. Tab Cài đặt của agent. Khi Controller giao cùng dải, agent báo lại: đã áp dụng, **đã có rule thủ công**, hoặc lý do chưa dùng được.
- **Đăng nhập hai lớp cho trang agent**, không bắt buộc, mặc định tắt. Controller bắt buộc được cho mọi agent, tắt trên mọi agent, hoặc đặt lại OTP cho từng máy.
- **Đặt lại mật khẩu agent từ Controller**. Quên mật khẩu thì gửi yêu cầu ngay ở trang đăng nhập của agent, so mã rồi duyệt trên Controller.
- **Sao lưu agent trên Controller**: mỗi gateway tự gửi bản sao lưu đã mã hóa. Khôi phục cài đặt bằng một nút; máy mới thay máy cũ giữ nguyên IP, khóa, port và route thủ công, thiết bị khác không phải quét lại QR.
- **Bật máy (WoL)** ngay trong danh sách thiết bị, ở dòng của gateway.
- Nhanh hơn: agent báo kết quả về Controller ngay khi có thay đổi, trước đây tối đa 2 giây. Trang Gateway chạy ít lệnh `wg` hơn mỗi lần làm mới.
- Hướng dẫn gọn hơn: bảng “muốn gì, bấm ở đâu” ở đầu trang Hướng dẫn và README.
- Sửa: trên Windows, route tới dải mạng do agent tạo trước lần khởi động lại nay vẫn được gỡ khi không cần nữa.
- Sửa: trên Windows, trang agent thỉnh thoảng không trả lời khi file cài đặt đang được ghi.
- Bỏ phần hỗ trợ máy chạy bản cũ hơn 113, cách chuyển từ bản 73 sang 74 và lệnh quản lý peer cũ. **Mọi máy phải đang ở bản 113 trước khi nâng.**

## 113

- **Lấy lại mật khẩu**: một lệnh trên VPS, NAS hoặc Windows in ra mật khẩu mới. Xem ở trang đăng nhập và Hướng dẫn.
- **Đăng nhập hai lớp** cho trang Controller, bằng mã 6 số trên điện thoại. Cài đặt → Tài khoản.
- **Tự sao lưu mỗi ngày** trên VPS, mặc định giữ 7 bản, tải về được kèm mật khẩu.
- **Cảnh báo hai máy dùng chung một config** ở Tổng quan và mục Thiết bị.
- **Chẩn đoán**, **Lưu lượng** (biểu đồ 30 ngày) và **Hạn dùng** cho từng máy: Thiết bị → Khác.
- **Bật máy từ xa** (Wake-on-LAN) qua gateway: mục Gateway. Agent cần bản 113.
- **Khóa riêng cho từng gateway**: Cài đặt → Khóa của gateway. Controller cài mới dùng luôn; bản đang chạy thì bạn bấm chuyển. Sau khi chuyển, đừng lùi VPS về bản cũ hơn 113.
- **Nhật ký có thời hạn** 7 ngày, 30 ngày hoặc 6 tháng, chọn ở Cài đặt của Controller và của từng agent. Mặc định 6 tháng. Bảng “Thay đổi gần đây” trong Cài đặt của agent được bỏ vì đã có ở Tổng quan.
- Sửa: một máy đổi khóa trên VPS không còn làm mọi máy khác ngừng cập nhật; khóa mới không bị khóa cũ thay lại khi interface khởi động lại; một interface lỗi không làm các interface khác không bật;
  gateway hơn 128 thiết bị đăng nhập lại được; IP đã hẹn cho gateway bị xóa được dùng lại; đổi IP không còn bị chặn bởi quyền còn sót của máy cũ.

## 112

- Trang **Hướng dẫn** của Controller và agent có thêm: đổi IP và port, laptop Windows chế độ client, cho các máy tới được nhau, tài khoản và mật khẩu, nhật ký của agent, lỗi thường gặp mới. Phần Bảo mật nói rõ lúc nào dữ liệu đồng bộ không đi trong tunnel.

## 111

- **Trang Controller mở nhanh gấp đôi khi VPS ở xa**: dữ liệu đi kèm trang thay vì hỏi từng phần, sau khi lưu chỉ hỏi lại một lần, và lưu không phải mở kết nối mới.
- Rà toàn bộ API của Controller và agent. Dữ liệu thiếu hoặc sai kiểu nay bị từ chối kèm lý do, không còn bị hiểu thành việc khác: duyệt máy, tạm khóa, bật tắt nối máy. Không tạo được tài khoản khi bỏ trống tên.
  IP công khai sai như `10.0.0.999` bị từ chối. Tạo interface thiếu `/24` có báo lỗi rõ. Agent không còn trả lời bằng thông báo thô của chương trình.
- Sửa lỗi máy Windows xin vào ở **chế độ client** bị Controller nhận thành gateway nên không vào được VPN.
- **Đồng bộ gần như tức thì.** NAS và gateway Windows nhận luôn danh sách mới qua kết nối đang chờ, không phải hỏi lại lần nữa. Máy Windows chế độ client cũng được báo ngay khi config đổi, trước đây tối đa 5 giây.
  Cần VPS và agent cùng bản 111. Agent bản cũ, hoặc khi kết nối chờ không dùng được, vẫn đồng bộ như trước.
- Tổng quan của Controller gọn hơn: bỏ mục **Chẩn đoán đồng bộ** (bảng agent kết nối gần đây, quyền và danh sách gửi, tín hiệu gần nhất). Số bản của từng máy vẫn có ở mục Gateway.

## 110

- Máy và thiết bị đang có kết nối nay ghi **Đã kết nối** thay cho “Đang kết nối”, trên trang Controller và trang agent, để không nhầm với đang chờ kết nối.

## 109

- **Đổi IP cho mọi máy trên Controller**: mục Thiết bị, mỗi dòng có nút **Đổi IP**, kể cả thiết bị và gateway được thêm ở nơi khác như WGDashboard. Quyền và tên được giữ.
  Thiết bị không lưu config trên VPS thì phải tự sửa dòng `Address` trên thiết bị đó.
- Gateway chưa đổi IP được thì trang Gateway ghi rõ lý do, ví dụ agent còn ở bản cũ.

## 108

- Sửa lỗi **Đổi IP của gateway** báo “Đang chuyển VPS” trên VPS đã nhận dữ liệu từ VPS cũ, dù việc chuyển đã xong. Chỉ cần nâng VPS; agent bản 107 vẫn đổi được.

## 107

- **Đổi IP của gateway từ Controller**: mục Gateway → **Đổi IP**. Agent bản 107 tự đổi, quyền và gateway mặc định được giữ. Không liên lạc được qua IP mới thì sau 2 phút tự quay về IP cũ.
  Chỉ với máy do Controller cấp IP và interface do agent tạo. Thiết bị dùng QR hoặc file nên mở lại config sau khi đổi.
- Tổng quan của agent gọn hơn: chỉ hiện 5 sự kiện đáng chú ý gần nhất (lỗi, thêm hoặc gỡ thiết bị, thao tác của bạn). Các dòng lặp lại hằng ngày nằm trong **Nhật ký đầy đủ**, bấm mới mở.
- Khi sửa thiết bị, ô IP nói rõ: gateway tự nhận IP mới, còn thiết bị dùng QR hoặc file phải nhập lại config.

## 106

- **Trang Controller mở nhanh hơn**, nhất là khi VPS ở xa: dùng lại kết nối, nén trang, trình duyệt nhớ mã của trang, và hỏi VPS nhiều việc cùng lúc.
- **Đổi port UDP của gateway từ Controller**: mục Gateway → **Đổi port UDP**. Agent bản 106 tự đổi sau vài giây; không liên lạc được qua port mới thì sau 2 phút tự quay về port cũ.
  Chỉ với interface do agent tạo. Router có chuyển tiếp port thì vẫn phải sửa ở router.
- Khi thêm, sửa thiết bị có ô **Port UDP của thiết bị** trong phần Tùy chọn. Để trống thì ứng dụng WireGuard tự chọn như trước.
- Windows: đổi port thì Windows Firewall được mở cho port mới ngay, không phải đợi khởi động lại agent.
- Mục **NAS** trong menu đổi tên thành **Gateway**.
- Bảo mật:
  - **Đổi mật khẩu** trên trang Controller (Cài đặt → Tài khoản) và trang agent. Đổi xong, các trình duyệt khác phải đăng nhập lại.
  - Trang agent khóa một phút sau 5 lần sai mật khẩu, phiên đăng nhập hết hạn sau 12 giờ, có nút Đăng xuất. Mật khẩu tạo mới từ 10 ký tự; mật khẩu đang có vẫn dùng được.
  - Trang Controller mở qua proxy: không thể giả địa chỉ để thử mật khẩu nhiều lần hơn.
  - Một máy không thể chiếm hết kết nối của trang web.
  - Mọi test chạy trên GitHub trước khi phát hành; các công cụ dùng để build được ghim đúng phiên bản.

## 105

- **Nút Cập nhật của Windows có trở lại.** Khi VPS đã lên bản mới, Tổng quan của agent Windows hiện nút **Cập nhật**: tải gói từ Controller, kiểm tra chữ ký rồi tự cài.
  Bản mới không chạy được thì bản cũ tự chạy lại. Máy đang chạy bản 87 đến 103 bấm được ngay. Máy đang chạy bản 104 phải chạy `Install.cmd` một lần.
  VPS và NAS vẫn cập nhật bằng cách đổi dòng `image`.

## 104

- **Bỏ chức năng tự cập nhật.** Trang của VPS, NAS và Windows chỉ hỏi GitHub và Docker Hub xem có bản mới không, rồi hiện dòng `image` cần sửa. Không còn đưa file zip lên,
  lệnh build, nút **Cập nhật ngay** của NAS và nút **Cập nhật** của Windows. Windows nâng cấp bằng `Install.cmd` của gói mới, khóa và cài đặt được giữ.
  Bản đã tải trước đây trong `state/program` và `state/source` được dọn khi khởi động.
- Sửa lỗi **mất mạng khi dùng DNS trong mạng của NAS**, ví dụ khi thiết bị đang ở cùng mạng đó, hoặc khi mạng dùng dải trông như địa chỉ công cộng. DNS nay luôn có đường riêng
  qua gateway. Thiết bị dùng QR hoặc file phải mở lại config; máy Windows chế độ client tự nhận.
- Sửa lỗi thiết bị bật **Tới các máy khác trong VPN cũng qua gateway này** mất DNS sau khi đổi gateway mặc định, nếu DNS nằm trong mạng sau gateway cũ.

## 103

- **Các máy trong VPN kết nối với nhau qua gateway**, ví dụ Remote Desktop từ laptop tới PC. Trước đây hai máy cùng nối được tới NAS vẫn không tới được nhau, vì máy nhận
  bỏ gói mang IP của máy kia khi gói đến từ NAS. Bật ở trang agent của NAS: **Cho các máy trong VPN kết nối với nhau**, hoặc trên Controller: Cài đặt → Interface.
  Máy nhận thấy IP của gateway thay vì IP của máy gọi. Agent Windows chưa làm được việc này vì NAT của Windows không hỗ trợ.
- Khi thêm, sửa thiết bị có mục **Tới các máy khác trong VPN cũng qua gateway này**: config chỉ còn VPS và gateway chính.
- Máy Windows chế độ client có nút **Cho máy khác vào**, mở tường lửa Windows cho dải VPN.

## 102

- **Ngừng quản lý interface hiện tại**, ở Cài đặt → Interface, không cần chuyển VPS. Trang bắt tải bản sao lưu trước, gõ XOA, rồi quay về bước chọn interface có sẵn hoặc tạo mới.
  Interface do trang này tạo bị xóa cùng khóa. Interface do nơi khác tạo vẫn chạy như cũ, chỉ dữ liệu trên trang bị xóa và quản lý lại được sau này.

## 101

- **VPS cũ quản lý interface khác.** Sau khi chuyển Controller sang VPS khác và bấm Kết thúc, trang của VPS cũ có nút **Xóa dữ liệu và quản lý interface khác**.
  Interface đã quản lý, khóa, thiết bị, quyền và nhật ký bị xóa hẳn, rồi trang quay về bước chọn interface có sẵn hoặc tạo mới. Tài khoản và cách mở web được giữ.
  Trang nêu tên máy nào chưa sang VPS mới trước khi xóa. Interface do nơi khác tạo, ví dụ WGDashboard, không bị xóa và không cho chọn lại vì VPS mới dùng cùng khóa.
- Sửa lỗi máy Windows chế độ client báo "VPS trả về cấu hình không hợp lệ" sau khi được duyệt, khi dải mạng của máy có IP của một gateway khác.
  Mỗi dải mạng nay chỉ nằm ở một peer. Nếu còn bị từ chối, trang Windows ghi rõ lý do.
- **Bắt tay được nhưng không có Internet.** Máy Windows chế độ client tự thử mỗi phút và báo hỏng ở đâu: chưa bắt tay với gateway, gateway không chuyển ra Internet,
  hay DNS không trả lời. Trang của máy đó, log của nó và nhật ký Controller đều ghi. Windows làm gateway ghi vào log khi chưa chia sẻ được Internet, kèm lý do.
- DNS được nhớ riêng cho từng gateway. Trước đây DNS trong mạng nhà của NAS cũng được gợi ý cho thiết bị đi qua gateway khác, nơi không tới được DNS đó.

## 100

- Bản công khai đầu tiên trên GitHub và Docker Hub.
- DNS gợi ý cho thiết bị đi qua gateway là 1.1.1.1. DNS bạn nhập khi tạo thiết bị được nhớ cho lần sau.

## Mới so với 98

- Sửa lỗi log của agent: khi VPS khởi động lại, log Docker hiện một loạt "Logging error … Read-only file system: agent.log". Agent không còn ghi file log vào thư mục
  chương trình. Đồng bộ không bị ảnh hưởng.
- Lỗi kết nối ghi bằng một dòng dễ hiểu, ví dụ "Chưa lấy được danh sách từ Controller: VPS từ chối kết nối, có thể Controller đang khởi động lại. Agent tự thử lại."
- Giờ trong mọi dòng log của Controller và agent đều là GMT+7. Trước đây một số dòng dùng giờ của máy.

## Mới so với 96

- Log lúc khởi động ghi rõ số bản: "WG Suite bản 98 · chế độ agent", và "Đã cập nhật từ bản … lên bản …" khi vừa đổi image (từ lần nâng sau bản 98).
- Agent: "Thiết bị gửi qua đây" đổi thành **Nhận từ Controller**, trong log và trong bảng thiết bị.
- Controller: log ghi **Đã gửi cho gateway** thay cho "ĐÃ GỬI cho agent".

**NAS cập nhật không cần build.** Khi Controller có bản mới, Tổng quan của NAS có hai nút, dùng song song được:
- **Cập nhật ngay**: tải bản đó từ Controller, kiểm tra chữ ký, để ở `state/program` rồi khởi động lại chương trình. Tunnel không bị tắt. Bản mới phải chạy ổn định
  một phút; nếu dừng hoặc hỏng file thì bản trước tự chạy lại, trang và log ghi lý do.
- **Tải về để build image**: như cũ, file nằm ở `state/source/wg-suite-vNN.tgz`, kèm lệnh build.
Image mới bằng hoặc mới hơn bản đã tải thì image được dùng. Có nút **Quay về bản trong image**. Bản nào cần thêm thành phần trong image thì trang báo phải build.
Image phải từ bản 98 trở lên. VPS vẫn cập nhật bằng image.

**Tab Cài đặt của agent** nay lấy cùng dữ liệu với Tổng quan: tên, AllowedIPs, "Nhận từ Controller", địa chỉ, trạng thái khớp hay khác; tự cập nhật mỗi 5 giây.
Trước đây tab này không hiện phần "Nhận từ Controller" và không tự tải lại nên có thể đang hiện giá trị cũ.

**Thống nhất cách gọi** trên Controller và agent: thiết bị (không còn lẫn peer, client), bắt tay, địa chỉ kết nối, đang kết nối / mất kết nối; AllowedIPs luôn viết IP của
thiết bị trước rồi các dải theo thứ tự; dung lượng dùng KB, MB, GB.

## Mới so với 95

- **Chỉ lưu** hoặc **Lưu và tạo QR** khi thêm, sửa thiết bị. Hai nút luôn nằm ở đáy màn hình. QR mở trong khung nhỏ hơn, vừa màn hình, nút Đóng luôn ở trên.
- Cột "Đi qua NAS" chỉ hiện AllowedIPs khi có dải thêm, đang chờ, bị lệch hoặc lỗi. Dòng `/32 ✓ khớp` bình thường không hiện nữa.
- **Mọi thao tác lưu, sửa, xóa đều có log**, cả khi bị từ chối, kèm lý do. Controller: log container và mục Nhật ký, bằng chữ dễ đọc. Agent: log container.
  Mật khẩu và khóa không được ghi.
- Log gọi thiết bị bằng tên và IP VPN thay cho public key, ví dụ "Phone (10.9.9.9) đổi địa chỉ: … → …", ở cả agent và Controller.
- Trang agent: địa chỉ Controller và địa chỉ VPS nằm chung một ô.
- **Tường lửa Windows**: mỗi lần khởi động, agent mở port UDP WireGuard để bắt tay được từ ngoài, và cho dải IP VPN đi vào máy. Có cả với tunnel tạo bằng ứng dụng
  WireGuard mà agent đang quản lý. Log ghi thành công hay lỗi; trang của agent hiện trạng thái và lệnh để chạy tay. Gỡ agent thì hai quy tắc này bị gỡ theo.
  Quy tắc dải VPN cho thiết bị trong VPN tới mọi dịch vụ của máy Windows đó, như chia sẻ file và Remote Desktop. Máy chỉ làm client không mở gì.
- **Docker trên VPS và NAS**: container không tự sửa tường lửa của máy. Cài xong, chương trình đọc iptables/ufw và nếu port cần dùng đang bị chặn thì báo trên trang,
  ở "Việc cần xử lý" và trong log, kèm lệnh để chạy tay; mở xong thì cảnh báo tự hết. Tường lửa của nhà cung cấp VPS không đọc được từ trong máy, phải tự mở.
- Ô chi tiết thiết bị trên agent bỏ ba dòng địa chỉ khi chúng giống nhau; chỉ hiện khi bị lệch.

## Mới so với 94

**Dải lưu ở "Sửa thiết bị" nay tới được gateway.** Trước đây "Dải mạng đi qua gateway này" chỉ nằm trong config của thiết bị: trang báo đã lưu nhưng agent
không nhận gì và không log nào ghi lại. Nay agent nhận, hiện "Nhận từ Controller: …" trong bảng thiết bị và ghi log; bảng Thiết bị của Controller cũng hiện.
Điện thoại hoặc máy không chạy agent client vẫn phải quét lại QR thì mới gửi theo dải mới; máy Windows chạy agent client tự nhận.

**Log từng chặng trên Controller**: "Đã lưu…" lúc bấm lưu, "Đã gửi cho gateway…" lúc agent lấy danh sách mới, rồi "THÀNH CÔNG", "LỖI" hoặc "CHƯA ÁP DỤNG".
Máy chỉ làm client cũng báo lại config mới đã dùng được hay lỗi.

**Sửa lỗi không mở được chi tiết thiết bị** trên trang agent khi đang có chữ được bôi đen ở chỗ khác, ví dụ vừa chép một dòng nhật ký.

## Mới so với 93

**Máy Windows chỉ làm client.** Trên Controller, mục NAS → Tạo gói Windows có thêm lựa chọn "Chỉ làm client". Máy đó xin vào VPN, bạn so mã và chọn
gateway và dải mạng đi qua nó khi duyệt (0.0.0.0/0, hoặc chỉ 1.1.1.1/32…); sau đó nó tự thêm VPS và mọi gateway được cấp quyền, và tự cập nhật khi Controller đổi, không cần QR hay file config.
- Agent Windows đang chạy gateway: mở trang của nó, bấm **Chuyển sang client** (hoặc ngược lại). Kết nối cũ chạy tới khi bạn duyệt; tunnel mới không lên thì kết nối cũ quay lại.
  Máy được cấp IP mới, bản ghi cũ trên Controller phải tự xóa. Thiết bị khác đang đi qua máy đó sẽ mất đường đi.
- Đổi địa chỉ gateway thì tunnel không ngắt; đổi IP, DNS hay dải mạng thì tunnel khởi động lại vài giây.
- Bị tạm khóa hoặc xóa trên Controller thì máy tự tắt VPN để không mất Internet. Có nút Tắt VPN / Bật VPN.
- Máy client không giữ khóa đăng ký chung, chỉ có khóa riêng để đọc config của chính nó.
- Cần VPS và agent Windows bản 94. Muốn đổi gateway hay dải mạng: Thiết bị → Sửa, máy tự nhận.

**AllowedIPs trên Controller**
- Máy gateway (như PC Windows) giờ sửa được dải của chính nó trên từng gateway khác. Trước đây nút Quyền của nó chỉ hiện thiết bị đi qua nó,
  nên dải nhập ở đó được lưu cho thiết bị khác.
- Bảng Thiết bị và nút Quyền ghi rõ agent nào đang dùng AllowedIPs nào: khớp, đang chờ, khác cấu hình, có lỗi (kèm lý do) hoặc agent mất kết nối.
- Nhập cả mạng VPN (như 10.9.9.0/24) cho một thiết bị thì trang báo ngay lý do và chỗ đúng để đặt.

**Log thành công và lỗi.** Agent ghi "Đang đặt…", "THÀNH CÔNG…" hoặc "LỖI…" kèm tên thiết bị, giá trị và lý do. Controller ghi lúc lưu, lúc agent báo đã dùng,
lúc agent báo lỗi, và "CHƯA ÁP DỤNG" nếu quá một phút; có trong log container và mục Nhật ký (loại "Agent áp dụng"). Lý do lỗi cần agent bản 94.

**Bấm vào một thiết bị** trong bảng của agent để xem AllowedIPs, public key, các địa chỉ, keepalive, bắt tay.

## Mới so với 92

**Tổng quan của Controller hiện IP công khai của từng agent**, ở mục Đồng bộ NAS. Đó là địa chỉ và port UDP mà WireGuard trên VPS đang thấy,
nên chỉ cần nâng VPS. Agent mất kết nối thì hiện địa chỉ cuối cùng và thời điểm; agent cùng mạng riêng với VPS thì ghi là mạng nội bộ.

**Bảng Thiết bị mới trên trang agent** (NAS và Windows): trạng thái bằng chữ, địa chỉ kết nối, tốc độ và lưu lượng theo phía thiết bị giống trang VPS.
Có ô tìm và nút lọc Đang kết nối / Mất kết nối; trên điện thoại mỗi thiết bị là một thẻ. Interface khác dùng cùng bảng này. Phần này cần nâng agent.
Ba địa chỉ giống nhau thì chỉ hiện "Khớp tất cả"; khác nhau thì nêu địa chỉ bị lệch. Public key, AllowedIPs chuyển vào Chẩn đoán → So sánh endpoint.

**Sửa lỗi agent không dùng dải AllowedIPs mới** (NAS và Windows, cần nâng agent):
- Dải thêm trên Controller, ví dụ 192.168.50.0/24, trước đây chỉ vào WireGuard mà không có route trên máy nên không gửi gói tới được. Agent nay tự tạo và gỡ route.
  Không tạo cho dải trùng mạng của chính máy đó, dải rộng hơn /8 hoặc dải chứa địa chỉ công khai của một máy trong VPN; log ghi rõ lý do.
- Một dải được cấp cho hai thiết bị trước đây làm agent bỏ cả danh sách. Nay chỉ dải đó không áp dụng cho thiết bị thứ hai, và log nêu tên.
- Danh sách có giá trị sai thì log nói sai chỗ nào.

Dải này đặt ở Thiết bị → Quyền. "Dải mạng đi qua gateway" khi sửa thiết bị là chuyện khác: chỉ đổi config trên thiết bị, không gửi cho agent.

## Mới so với 91

**Trình cài và gỡ trên Windows hiện đúng dấu tiếng Việt** trong cửa sổ CMD: dùng UTF-8 và tự đổi sang font Consolas nếu font đang dùng không có
chữ Việt. Các câu trước đây viết không dấu nay có dấu. Tìm được Python cả khi tên người dùng Windows có dấu.

## Mới so với 90

**VPS cũ báo rõ là đã chuyển.** Sau khi Kết thúc, mọi trang của nó thành một màn hình "Đã chuyển sang VPS khác": Controller mới ở đâu, interface đã
tắt chưa, máy nào đã sang, và nhật ký chuyển. Không còn các trang quản lý trông như đang lỗi.

**VPS cũ vẫn trả lời sau khi kết thúc**, ở IP công khai và port TCP đồng bộ của nó: chỉ về lần chuyển, không quản lý thiết bị nữa. Hãy giữ
container đó chạy và port đó mở tới khi mọi máy đã sang. Agent không gọi được Controller quá 30 giây thì tự hỏi VPS cũ ở đó, lấy địa chỉ mới rồi sang.

**Agent báo lỗi port.** Agent thử VPS mới từ chính mạng của nó và gửi về: TCP nào không trả lời, UDP nào không bắt tay được. Cả hai VPS hiện
lý do cạnh tên máy. Agent gọi Controller qua IP công khai thì thử TCP trước, chưa mở thì không rời VPS cũ nên không bị ngắt.

**Nhật ký chuyển** có trong log container và mục Nhật ký của cả hai VPS, và trong log của agent: "Đã đổi Controller: từ … sang …".

Sửa lỗi trong luồng chuyển:
- Agent không còn tự kéo về VPS mới khi bạn sửa Địa chỉ VPS về VPS cũ.
- VPS cũ chỉ cho Kết thúc khi gọi được VPS mới ngay lúc đó.
- VPS mới khởi động lại giữa lúc chờ đồng ý mà port bận thì báo lỗi trên trang, không khởi động lặp.
- Bấm Thử lại nhanh không còn tạo hai lượt nhận dữ liệu chạy cùng lúc.
- VPS cũ kết thúc thì VPS mới tự biết và đóng thông báo.

## Mới so với 89

**Chuyển VPS không cần file.** VPS cũ: Cài đặt → Sao lưu và chuyển VPS → **Tạo mã chuyển**. VPS mới: dán mã ở trang cài. Nó tự hỏi VPS cũ
dải IP, port và điền địa chỉ của chính nó. Mã dùng được 7 ngày và chỉ cho phép hỏi; dữ liệu chỉ được giao sau khi so mã 8 số và đồng ý.

**Hai VPS tự xác nhận nhau.** Khoảng 10 giây một lần, VPS cũ gọi thử địa chỉ, TCP, UDP của VPS mới, còn VPS mới tự báo trùng interface hay dải IP.
Kết quả hiện trên cả hai trang; trang VPS mới kèm cách mở port còn đóng. Còn mục không đạt thì không đồng ý được, VPS cũ chưa bị khóa sửa.
VPS mới chạy rồi, VPS cũ gọi thử lại và chỉ báo agent đổi địa chỉ khi đã gọi được TCP. UDP của WireGuard lúc đó không thử được từ ngoài.

**Xóa trạng thái chuyển** có trên cả hai VPS. Đã đồng ý mà VPS mới chưa chạy: **Làm lại từ bước kiểm tra**, dùng lại được mã cũ.
VPS mới đã nhận dữ liệu mà lỗi: **Chuyển bị lỗi? Hủy và chuyển lại từ đầu** xóa thiết bị, khóa, interface đã nhận và về lại trang cài; tài khoản giữ nguyên.
VPS cũ bản 88, 89 thì bấm Hủy chuyển ở đó rồi tạo file chuyển mới.

**Sao lưu và chuyển VPS** nằm chung một mục, chỉ còn một loại file. File có "chuyen-vps" trong tên dùng thay mã được trong 7 ngày, sau đó
vẫn khôi phục được. File nay có cả khóa của interface do WGDashboard tạo, nên hãy giữ kín.

VPS cũ chạy 88, 89 vẫn chuyển được sang 90 bằng file chuyển của bản đó; mã chuyển và phần tự kiểm tra cần VPS cũ chạy 90.

## Mới so với 88

Sửa lỗi chuyển VPS: VPS mới báo "Port UDP … đang có chương trình khác dùng" dù port trống, vì chính trang web chưa kịp nhả port.
Khi nhận dữ liệu bị lỗi, trang có nút **Thử lại**, không cần tạo file chuyển mới. VPS cũ và agent chạy 88 dùng được với VPS mới 89.

## Mới so với 87

**Chuyển Controller sang VPS khác**, giữ dải IP, khóa, thiết bị và quyền:

1. VPS cũ: Cài đặt → Chuyển VPS → Tạo file chuyển (mã hóa bằng mật khẩu, dùng trong 7 ngày).
2. VPS mới: cài bản 88, ở trang cài chọn file đó, nhập địa chỉ và port mới, gửi yêu cầu. Chưa có interface nào được bật.
3. VPS cũ: so mã rồi đồng ý. Nó thử TCP và UDP của VPS mới trước, và báo nếu port chưa mở.
4. VPS mới lấy dữ liệu tại thời điểm đó và chạy. Khi nó chạy rồi, VPS cũ mới bảo agent đổi địa chỉ.
5. Agent chỉ ở lại khi VPS mới xác nhận; sau 2 phút không được thì quay về VPS cũ và thử lại sau 5 phút.
6. Mọi máy đã sang: bấm Kết thúc trên VPS cũ. Dữ liệu ở đó còn nguyên, có nút dùng lại.

- Từ lúc đồng ý, VPS cũ vẫn chạy nhưng không cho sửa, vì dữ liệu đã giao cho VPS mới.
- Interface do WGDashboard tạo cũng chuyển được: VPS cũ đọc khóa của interface lúc tạo file. Sau đó phải tự tắt interface cũ trong WGDashboard.
  Thiết bị dùng PresharedKey phải tạo lại.
- Agent trước bản 88 phải sửa tay "Địa chỉ VPS". Điện thoại, máy tính không có agent phải quét lại QR nếu config ghi IP; ghi tên miền thì trỏ DNS.
- Tài khoản web không đi theo. Repo GitHub ở mục Nâng cấp nhập lại nếu cần.

## Mới so với 86

**Hướng dẫn, kiểm tra và giới thiệu** ngay trên trang quản trị của VPS, NAS và Windows (`/guide`): lấy mã trong log, mở tường lửa ở từng
chặng, nối NAS, lỗi thường gặp. Đăng nhập rồi thì các lệnh có sẵn IP và port thật. "Kiểm tra và hỗ trợ" tạo báo cáo đã che IP công khai.

**Tổng quan của agent** hiện đang nối tới Controller nào, bản mấy, qua địa chỉ WireGuard nào. Thiết bị hiện tên đặt trên Controller và IP;
public key, AllowedIPs nằm trong "Chi tiết". VPS hiện phiên bản của chính nó ở đầu trang.

**Nâng cấp**
- VPS: Cài đặt → Nâng cấp, đưa file zip lên hoặc lấy từ Release của một repo GitHub công khai. Trang để sẵn và hiện **một** lệnh build.
- NAS: khi VPS lên bản mới, trang agent báo và tải mã nguồn từ Controller, rồi hiện một lệnh build.
- Windows (từ bản 87): bấm Cập nhật, agent tự cài và tự quay về bản cũ nếu bản mới không chạy.
- Gói đi từ Controller được ký theo từng phần bằng khóa của phiên đồng bộ. Chương trình không điều khiển Docker, nên lệnh build do bạn chạy.

**Gói Windows** tạo ở mục NAS → "Tạo gói Windows", điền sẵn địa chỉ VPS, không chứa khóa. Máy Windows tự cài trước WireGuard và Python.

**Windows**: khóa WireGuard và cài đặt được mã hóa bằng DPAPI của tài khoản SYSTEM; dữ liệu của bản cũ được mã hóa ở lần chạy đầu.
Trình cài hiện link và mã, tạo biểu tượng WG Agent trên desktop.

**Nhẹ hơn**: các phần của agent dùng chung một lần đọc WireGuard thay vì mỗi phần tự đọc. Trang VPS chỉ hỏi lại phần đang mở.

## Mới so với 85

Phân biệt các agent trên Controller: mỗi máy có **tên**, **loại** (NAS hoặc Windows, tự nhận ra) và **phiên bản**. Đặt tên ở mục NAS ("Đặt tên")
hoặc ngay lúc duyệt máy mới. Tên hiện ở Tổng quan, Thiết bị, ô chọn gateway và trong phần giải thích của QR.
Trang của agent cũng hiện phiên bản đang chạy; phần này cần nâng agent.


## Mới so với 84

**Config của thiết bị có đủ mọi gateway mà nó thuộc về.** Gateway mặc định mang 0.0.0.0/0 để ra Internet; các gateway khác chỉ mang IP /32 của chúng, để liên lạc nội bộ. Muốn đổi đường ra Internet trên điện thoại thì chuyển 0.0.0.0/0
sang peer khác trong ứng dụng WireGuard.

- **Gateway mặc định** đặt ở mục NAS trên web VPS ("Đặt làm mặc định"). Chưa đặt thì là gateway có IP nhỏ nhất, thường là .2.
  Thiết bị theo mặc định sẽ đổi theo khi mở lại QR; thiết bị đã chọn gateway riêng thì giữ nguyên.
- Peer VPS mang cả dải /24, nên các thiết bị tới được nhau qua VPS. Đường tới gateway dùng /32 nên đi thẳng.
- Khi tạo hoặc sửa thiết bị, chọn được từng gateway. Bỏ chọn là thu hồi quyền ở gateway đó.
- Thiết bị tạo từ bản 79: bấm "QR / config" là có config mới, không phải tạo lại.
- Duyệt thêm gateway mới thì thiết bị phải quét lại QR mới có gateway đó.

## Mới so với 83

**Sao lưu trên web VPS**: Cài đặt → Sao lưu. File `.wgbackup` mã hóa bằng mật khẩu bạn đặt (scrypt, AES-256-GCM), gồm thiết bị, quyền,
khóa đăng ký, khóa đã lưu và interface do trang tạo; không có tài khoản web. Trang cài của VPS mới (từ bản 84) nhận cả file này và `.tgz`.

## Mới so với 82

**Nhập Controller cũ khi cài** (chuyển VPS hoặc khôi phục): trang cài nhận file `.tgz` của thư mục `state` trên VPS cũ, từ bản 70 trở lên.
Giữ thiết bị, quyền, khóa đăng ký, khóa riêng đã lưu và interface do trang tạo. Tài khoản web là tài khoản mới tạo trên VPS này.
Interface do WGDashboard tạo không có khóa trong file; khôi phục nó trước bằng cùng khóa. Controller đang chạy không cần nâng cấp.

**Địa chỉ VPS trên NAS** sửa được ở "Port, keepalive và địa chỉ VPS", dùng khi VPS đổi IP. Chỉ có với interface do NAS tạo.

## Mới so với 81

**Punch nhanh hơn.** Khi thiết bị nối lại từ địa chỉ mới:

- VPS nhìn địa chỉ mỗi 0,5 giây (trước là 2) và không bỏ lỡ khi bắt tay còn dở.
- Agent giữ sẵn một yêu cầu chờ; VPS trả lời ngay khi danh sách thay đổi. Ngoài ra agent vẫn tự hỏi
  mỗi 2 giây, đặt được từ 1 giây. Cài đặt cũ đang là 5 giây (mặc định trước đây) được hiểu là 2.
- NAS gửi gói tới địa chỉ mới ngay, không đợi nhịp keepalive hay giới hạn 5 giây của WireGuard.

Cần nâng **cả VPS và NAS** mới có đủ. Bản cũ và bản 82 vẫn nói chuyện được với nhau như trước.

## Mới so với 80

Sửa nút "Xem thiết bị và quyền" ở mục NAS trên VPS: trước đây báo "Query parameters are unsupported".

Tên thiết bị có thể để trống khi tạo: trang tự đặt một tên dễ nhớ, không trùng.

**Đổi chế độ trên web** khi cài nhầm VPS thành NAS hoặc ngược lại: cuối trang Cài đặt của VPS, hoặc cuối trang chính của NAS.
Không cần sửa `WG_MODE` trong stack; lựa chọn trên web được giữ cho tới khi bạn đổi `WG_MODE`. Mỗi chế độ có dữ liệu và tài khoản
riêng (`state/mode-agent` hoặc `state/mode-controller`), đổi lại là dùng tiếp. Interface do chế độ cũ tạo bị tắt khi đổi.
Đã đổi chế độ thì đừng quay về image cũ hơn 81: bản cũ sẽ dừng vì `WG_MODE` không khớp.

Compose cho NAS không còn đoạn `logging`: ép `json-file` làm log không hiện trong giao diện container của DSM.

## Mới so với 79

- **Quyền file trên VPS**: thư mục `data` là 0700 và mọi file trong đó là 0600, được siết lại mỗi lần container khởi động.
- **Cảnh báo tường lửa trên NAS**: khi firewall DSM chặn dải IP của interface do NAS tạo, trang web hiện đúng dải IP và mặt nạ
  cần cho phép, kèm từng bước. Log cũng có một dòng khi bắt đầu và khi hết bị chặn. Chương trình chỉ đọc, không sửa firewall DSM.
- **Sửa thiết bị đã cấp**: tên, IP, DNS, NAS và dải mạng. Áp dụng cho thiết bị tạo từ bản 79. Khóa giữ nguyên nhưng phải quét lại QR.
  Đổi sang NAS khác thì quyền trên NAS cũ vẫn còn; bỏ ở nút Quyền nếu không cần.
- **Dùng VPS một mình, không cần NAS**: lưu lượng và tốc độ từng thiết bị, tạm khóa và mở khóa, chọn "Toàn bộ Internet qua VPS",
  đổi port và khởi động lại interface do trang này tạo. Phần dành cho NAS tự ẩn cho tới khi có NAS tham gia.
  Lưu lượng đếm từ lần interface khởi động gần nhất.
- **Link chia sẻ** từng thiết bị: xem QR và tải config mà không cần đăng nhập. Hạn 1 giờ, 24 giờ hoặc 7 ngày, có loại chỉ mở một lần,
  thu hồi được. Mỗi thiết bị có một link; tạo link mới thì link cũ hỏng. Cần web VPS mở được từ ngoài. Nếu dùng Cloudflare Access,
  phải cho phép không đăng nhập ba đường dẫn `/share`, `/api/share` và `/peerconfig.js`.
- **Hướng dẫn lấy mã cài đặt** ngay trên trang, có lệnh sao chép. VPS cũng in lại mã mỗi 5 phút.
- **Trang đăng nhập mới**, báo lỗi tại ô nhập và có nút hiện mật khẩu. Mở port của từng interface trên NAS khi chưa đăng nhập
  sẽ về trang đăng nhập chung.
- **Menu gọn hơn**. VPS: Tổng quan, Thiết bị, NAS, Cài đặt, Nhật ký. NAS: Tổng quan, Cài đặt, Internet và firewall.

## Mới so với 78

- **Xóa peer** trên Controller: gỡ khỏi WireGuard của VPS, xóa bản ghi, quyền, nhãn, khóa đã lưu và trả lại IP. Mọi agent từ
  bản 79 gỡ theo, kể cả peer mà agent không nhớ đã thêm. Nút "Dọn … peer đã xóa" dọn các bản ghi cũ còn sót.
  Controller giữ public key vừa xóa trong 30 ngày để báo cho agent; danh sách này không hiện trên web.
  Peer do WGDashboard tạo phải xóa cả trong WGDashboard, nếu không sẽ xuất hiện lại.
- **Mở lại QR và tải config** ở "Thiết bị và quyền". QR được vẽ lúc bấm, địa chỉ VPS và NAS là địa chỉ hiện tại.
  Để làm được việc này, khóa riêng của peer tạo từ bản 79 được lưu trong database: hãy giữ kín thư mục dữ liệu và bản sao lưu.
  Peer tạo bằng bản cũ không mở lại được, phải xóa rồi tạo lại.
- **Config client**: keepalive 25 giây tới VPS, 2 giây tới NAS. DNS mặc định DNS của bạn khi đi qua NAS, sửa được và được nhớ.
  DNS trong mạng riêng tự được thêm vào dải đi qua NAS.
- **NAS**: keepalive tới client mặc định 2 giây cho lần cài mới, sửa được từ 1 đến 120. Kết nối tới VPS dùng 25 giây.
  Interface đã cài giữ giá trị cũ cho tới khi bạn đổi ở "Port và keepalive".
- **Báo địa chỉ nhanh hơn**: VPS ghi nhận client vừa kết nối trong khoảng 2 giây thay vì 10 giây.
- **Menu mới** trên VPS: Tổng quan, Thiết bị và quyền, Thêm thiết bị, NAS, Nhật ký, Cài đặt. Trang NAS bỏ các mục API.

## Mới so với 77

**NAS chọn được port UDP và keepalive của interface do NAS tạo**, lúc xin peer và cả sau đó (nút "Port và keepalive").
Port được gợi ý từ 51820, bỏ qua port đang bận. Keepalive mặc định 25 giây, dùng cho cả VPS và client.
Đổi port xong nhớ mở port mới trên firewall/router. Config client có Endpoint của NAS cũ có thể phải sửa.
Interface có sẵn (WGDashboard) vẫn đổi port ở nơi đã tạo ra nó.

Nếu firewall DSM đang bật, thêm dải IP của interface mới vào quy tắc Cho phép, đặt trên quy tắc từ chối.

## Mới so với 76

**Config của client có cả peer NAS** để kết nối thẳng (UDP hole punching), không chỉ VPS:

- Khi tạo peer, chọn NAS và dải mạng đi qua NAS (mặc định 0.0.0.0/0). Client được cấp quyền trên NAS đó ngay.
- Endpoint của NAS là địa chỉ VPS đang thấy. VPS báo endpoint của client cho agent, agent gửi gói tới client, hai bên cùng mở NAT.
- Config tạo bằng bản cũ: mở "Config đã tạo trước đây chưa có NAS?" và thêm đoạn có sẵn vào cuối config.
- Không đi thẳng được nếu router của NAS hoặc mạng của client đổi port theo từng đích (symmetric NAT). Khi đó mở port UDP của
  interface trên router của NAS và sửa Endpoint trong config thành địa chỉ đó.
- Nếu IP hoặc port công khai của NAS đổi, endpoint trong config cũ có thể phải cập nhật.

## Mới so với 75

**Tạo interface mới** luôn là một lựa chọn ngang hàng với các interface có sẵn, trên cả VPS và NAS. Tên và dải IP còn trống được gợi ý sẵn.

**Rule forward và NAT** được tạo cùng interface mới, theo đúng tên và dải IP của nó (bỏ chọn được):

    FORWARD      -i wgs0 -s 10.66.0.0/24 -j ACCEPT
    FORWARD      -o wgs0 -d 10.66.0.0/24 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    POSTROUTING  -s 10.66.0.0/24 ! -o wgs0 -j MASQUERADE

Rule bị mất do firewall nạp lại sẽ được tạo lại sau khoảng 10 giây. Xóa interface trên web thì rule được gỡ.
Interface có sẵn và rule của nó không bị thay đổi. `ip_forward` là cài đặt của máy: trang web chỉ báo nếu đang tắt.
Rule không mở port vào máy; TCP đồng bộ và UDP WireGuard vẫn phải mở trên tường lửa VPS.

## Mới so với 74

- **Trang cài NAS gọn hơn**: hiện interface và tình trạng tunnel, nhập IP Controller, gửi yêu cầu, duyệt trên VPS là xong.
  IP Controller luôn do bạn quyết định; trang chỉ gợi ý khi có Controller trả lời trong tunnel (port 9555 rồi 9000).
- **NAS chưa có interface**: gửi yêu cầu xin peer tới IP công khai của VPS. Duyệt xong, VPS cấp IP và NAS tự tạo
  interface bằng wg-quick. Khóa riêng được tạo trên NAS và không rời khỏi NAS.
- **VPS**: chọn interface đang có hoặc tạo interface mới với IP ban đầu, port UDP và tên tự đặt.
- **Tạo peer** cho điện thoại, máy tính: mã QR và file .conf.
- **Phiên bản agent** hiện trên dashboard VPS. Agent trước bản 75 hiện "Chưa rõ".
- Port đồng bộ mặc định của bản cài mới là TCP 9555. Bản đã cài giữ port cũ.
- Mã cài đặt của NAS được in lại mỗi 5 phút cho tới khi tạo tài khoản.

## Interface và peer do chương trình tạo

- File nằm ở `state/wireguard/<tên>.conf`, đúng chuẩn wg-quick. Container bật lại sau khi khởi động máy, nên
  không cần `systemctl enable wg-quick@…`. Không chép file này sang WGDashboard để hai nơi cùng quản lý.
- Dừng container không tắt interface. Muốn bỏ hẳn trên NAS: Ngừng quản lý rồi Xóa interface trên web.
  Trên VPS: dừng container, chạy `sudo ip link delete wgs0`; rule còn lại không khớp gì và mất khi khởi động lại máy.
- Peer do VPS cấp được thêm trực tiếp vào WireGuard và nạp lại nếu interface khởi động lại. Với interface của
  WGDashboard, WGDashboard không biết các IP này: nếu nó cấp trùng IP cho máy khác thì peer của Controller không được nạp lại.
- Xóa peer trên web làm máy đó mất kết nối ngay.

## Lên từ 73 hoặc 74

Đổi image thành `wg-suite:v100`, giữ nguyên thư mục `/state`. Với gói 73 phải bấm chuyển sang 74 trên web trước.
Quay lại được bằng cách đổi image về bản cũ, miễn là chưa tạo interface mới bằng bản 75/76.
Nâng VPS trước, NAS sau. NAS 76 chạy được với VPS 73/74, trừ việc xin peer.

## Chạy thử song song

`compose.test-vps.yml` và `compose.test-nas.yml` dùng container, port và thư mục riêng. Trên VPS hãy **tạo interface mới**
với dải IP khác; không chọn interface mà Controller đang dùng quản lý. Cần mở TCP 9555 và port UDP của interface mới.

Test: `python tests/run.py` (cần `cryptography`).
## beta148.1

- Vá route prefix agent/controller, lỗi JSON settings và kiểm tra blob backup/gói Windows.
- Enrollment kiểm tra interface thật, `AllowedIPs /32`, conflict registry và session theo identity hiện tại.
- Controller hỗ trợ `VPS_WEB_TRUSTED_PROXIES`; Windows retry file state có giới hạn.
- Beta chưa kiểm chứng mạng WireGuard thật; rollback về bản chính thức 147.

## beta148.2

- Sửa lỗi CI beta148.1: bỏ import thừa và đồng bộ `compose.beta.yml`.
- Giữ toàn bộ nội dung audit của beta148.1; rollback về bản chính thức 147.

## beta148.3

- Relay và ack kiểm tra session đúng identity hiện tại; gateway bị xóa hoặc đổi key bị từ chối.
- API settings dưới `/agent/i/<interface>/` trả JSON lỗi tiếng Việt; enrollment chặn conflict IP/key và IP đặc biệt trước `wg set`.
- Cloudflare `Cf-Connecting-Ip` chỉ được tin từ `VPS_WEB_TRUSTED_PROXIES`; log Windows tiếp tục ghi khi xoay log tạm thời bị khóa.
- Chưa kiểm chứng mạng WireGuard thật; rollback về image `lht99/wg-suite:147`.

## beta148.4

- Enrollment kiểm tra lại IP pending/restore, schema và rollback `wg set` nếu ghi registry/grant lỗi.
- Long-poll kiểm tra identity lại trước khi trả export/job; trusted proxy Controller dùng chung hai biến cấu hình.
- API sai method trả JSON, endpoint history Windows có retry giới hạn; logout Controller hết hạn cookie.
- Chưa kiểm chứng mạng WireGuard thật; rollback về image `lht99/wg-suite:147`.

## beta148.5

- Sửa lỗi duyệt gateway dùng nhầm dải IP mặc định; kiểm tra theo network thật của interface Controller.
- Chưa kiểm chứng mạng WireGuard thật; rollback về image `lht99/wg-suite:147`.

## 148

- Relay/session identity được kiểm tra lại khi long-poll, export và ack; gateway đổi key hoặc bị xóa bị từ chối.
- Enrollment kiểm tra IP theo network thật của interface, conflict registry/issued peers và rollback peer nếu ghi DB lỗi.
- API agent prefixed trả JSON lỗi, trusted proxy Cloudflare hợp nhất, endpoint history và log Windows có retry giới hạn.
- Rollback về image `lht99/wg-suite:147`.

