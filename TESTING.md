# Kiểm thử

## Web Controller một cổng

- Kiểm tra /controller/ready, /guide, API, SSE, tải gói Windows và bản sao lưu qua một upstream. Mở link chia sẻ cũ và mới bằng trình duyệt chưa đăng nhập.
- Kiểm tra cookie, Host và Origin, proxy HTTPS tin cậy và proxy ngoài. Kiểm tra tách /agent/ và /controller/.
- Thử Edge 375px và desktop ở chế độ sáng/tối. Giữ cổng và bind đã lưu khi nâng cấp.


## Endpoint beta144.1

- Kiểm tra ưu tiên bắt tay VPS, bằng chứng P2P còn mới và đúng quyền, từ chối endpoint LAN cho peer ngoài mạng và báo cáo cũ.
- Thử điện thoại QR trong LAN không hỗ trợ hairpin, peer ngoài chủ động bắt tay; xác nhận giữ endpoint roaming còn sống. Kiểm tra nguồn và tuổi trên màn hình 375px và desktop.
- Mạng WireGuard thật và NAT cần kiểm tra riêng. Có thể quay về bản 143 sau khi sao lưu trạng thái.

## Đồng bộ qua node phụ beta139.2

- Thử đường trực tiếp, ngắt đường tới Controller rồi xác nhận chuyển qua node có liên kết P2P còn mới. Ngắt node đó để thử node tiếp theo.
- Xác nhận báo cáo sai chủ, cũ hoặc ngoài quyền bị loại. Node chuyển tiếp không đọc được khung; phát lại và vòng lặp bị chặn.
- Thử với agent cũ, đồ thị 50 node và giao diện 375px khi hệ điều hành bật giảm chuyển động. Đèn ping và lưu lượng vẫn chạy.
- Kiểm tra đường đi và mất/nối lại trên mạng WireGuard thật trước khi triển khai rộng.

## Gateway dự phòng beta139.1

- Bật tự chuyển cho máy có agent, cấp riêng các gateway dự phòng. Khi gateway chính khỏe, xác nhận máy luôn dùng nó dù gateway khác nhanh hơn.
- Ngắt Internet của gateway chính nhưng giữ WireGuard hoạt động. Sau các lần kiểm tra lỗi, xác nhận chọn gateway được cấp quyền có ping thấp nhất và còn Internet. Thử ngắt Internet của máy nhanh nhất, rồi tất cả gateway dự phòng để kiểm tra đường VPS cuối cùng.
- Khôi phục gateway chính, chờ ổn định và kiểm tra tự quay về. Thử chập chờn, thu quyền và QR tĩnh. Đối chiếu trạng thái, lý do và độ trễ trong trang agent và nhật ký Controller.
- Các ca mô phỏng không chứng minh đường Internet thật. Thử trên mạng WireGuard thật trước khi dùng rộng rãi.

Trang này ghi **cần thử gì** trước khi phát hành, **chạy thế nào**, và **việc còn lại**. Thêm tính năng thì thêm một dòng vào bảng và một bước vào kịch bản.

## Chạy

| Lệnh | Thử gì | Khoảng |
|---|---|---|
| `python -X utf8 tests/static.py` | Tên chưa khai báo, hàm đã bỏ mà còn chỗ gọi, script của trang hỏng, phần Windows chưa tạo lại | 5 giây |
| `python -X utf8 -B tests/run.py` | Từng phần của Controller và agent | 1 phút |
| `cd windows && python -X utf8 -B -m unittest discover tests` | Phần chỉ có trên Windows | 1 giây |
| `python -X utf8 tests/system/run.py` | Cả hệ thống: chương trình thật của Controller, gateway và client, WireGuard giả | 4 phút |
| `sudo bash tests/relay_netns.sh` | WireGuard và iptables thật, chỉ trên Linux | 1 phút |

Chạy một kịch bản: `python -X utf8 tests/system/run.py nas routes`. Kịch bản lỗi thì thư mục `wg-suite-*` trong thư mục tạm được giữ lại, có log của từng máy.

GitHub Actions chạy tất cả ở mỗi lần đẩy `main`. Gắn tag thì `release.yml` chạy lại tất cả trước, **đạt hết mới phát hành**.

## Kịch bản cả hệ thống

Nằm trong `tests/system/scenarios.py`, mỗi hàm một phần, chạy với gateway là NAS và là Windows.

| Hàm | Tính năng được thử |
|---|---|
| `routes` | Route thủ công: thêm, xóa, nhập sai, Controller giao cùng dải, giao cho máy khác, lấy lại, khởi động lại agent, mất VPS, thời gian đồng bộ hai chiều |
| `route_diagnostics` | Giao việc và nhận kết quả hai chiều qua đồng bộ có chữ ký, từ chối người chưa đăng nhập, thiết bị thuần chỉ là đích |
| Web agent một cổng | Đăng nhập một lần, mở Hướng dẫn và hai interface cùng origin, thử 375px và desktop ở chế độ sáng/tối, kiểm tra Hướng dẫn Controller |
| `sign_in` | OTP của agent: bật, bắt buộc, đặt lại, tắt cho mọi máy; yêu cầu hỗ trợ bị từ chối và được duyệt; mật khẩu mới; không lộ mật khẩu trong log |
| `copies` | Sao lưu agent: đã mã hóa, khôi phục cho agent đang chạy, máy mới thay máy cũ, chọn sai bản, máy cũ còn chạy |
| `client` | Laptop Windows chỉ làm client: vào VPN, đổi dải, tạm khóa, tắt bật, tường lửa, OTP, đặt lại mật khẩu, mất VPS, khởi động lại, đổi IP, bị xóa |
| `buttons` | Chia sẻ link, đổi port, chuyển tiếp, sao lưu, gói Windows, đổi port đồng bộ; agent: port, tạm dừng, chạy lại, ngừng quản lý, thêm lại, xóa |
| `moving` | Chuyển Controller sang VPS khác, gateway tự đi theo, xóa dữ liệu ở VPS cũ |
| `daily` | Thiết bị và QR, hạn dùng, chẩn đoán, đổi IP, WoL, nhật ký, sao lưu VPS, khóa riêng, port và IP của gateway, OTP và mật khẩu của Controller, mọi trang mở được |
| `wake` | WoL từ Controller tới máy trong LAN: đúng máy, IP lạ cùng dây mạng, LAN thứ hai, nhiều máy liền nhau, sau router, agent khởi động lại, không có LAN |
| `home` | DDNS của gateway: ghi vào QR, lệch thì dùng IP public, nhập sai, không lọt sang agent; QR trong nhà; laptop về nhà, ra ngoài, mạng lạ trùng số |
| `odd` | Mọi API của trang Controller và trang agent với dữ liệu thiếu hoặc sai kiểu: phải bị từ chối kèm lý do, không được lỗi 500 |
| `mixed` | Bản liền trước ở một phía, bản này ở phía kia |

## Chẩn đoán route

### Sync relay và nhật ký kết nối

- `tests/next/agent/test_sync_relay.py` thử chuyển sang node khi hai đường tới Controller lỗi, khung mã hóa, vé hết hạn, sai node và phát lại.
- `tests/next/controller/test_sync_relay.py` thử lưu sự kiện, loại bản lặp, nhận biết máy im lặng và nối lại. Agent cũ không gửi `relay_v` vẫn dùng luồng sync cũ.
- Trên mạng thật, kiểm tra một gateway có khóa riêng và trang web sẵn có truy cập được qua VPN. Chỉ node được cấp quyền mới nhận khung. Nếu trang chỉ nghe trên localhost thì node không được chọn làm relay. Không mở cổng hay đổi firewall để thử.
- Vé relay có hiệu lực tối đa 120 giây. Sau khi thu hồi quyền, Controller ngừng cấp vé mới. Khung bên trong vẫn cần xác thực riêng tại Controller.
- Đối chiếu đường và thời gian ở Controller với trang agent. Độ trễ sync hiển thị là thời gian mở kết nối TCP tới chặng đầu. Kiểm tra mất cả hai đường, chuyển relay, nối lại và màn hình 375 px. Chưa kiểm chứng trên WireGuard thật.

- `tests/next/controller/test_route_diagnostics.py` thử giao việc theo máy nguồn, quyền, chữ ký, máy cũ, hết hạn và đường qua Controller.
- `tests/next/agent/test_route_probe.py` thử lệnh Windows/Linux, thiếu lệnh, đọc route và bắt tay. `tests/next/agent/test_client_failover.py` thử chuyển Internet qua Controller.
- Mở **Chẩn đoán route** ở màn hình 375 px và desktop. Kiểm tra menu, sơ đồ, chọn cạnh và xem độ trễ, mất gói.
- Chọn máy nguồn rồi bấm **Đo máy nguồn**. Kiểm tra vị trí nút ổn định, chấm sáng theo lượt đo thật, dấu đỏ khi mất gói và tùy chọn giảm chuyển động.
- Vòng mới chỉ chạy Ping. Thử agent cũ, máy mất kết nối, đường trực tiếp và ước lượng qua Controller. Cần thử riêng trên mạng WireGuard thật, gồm relay và chuyển Internet qua VPS.
- Agent beta138.6 đo tối đa 12 đích cùng lúc, toàn hệ thống tối đa 24 việc. Agent beta138.5 nhận từng việc, tối đa 4 đích. Máy chưa hỗ trợ Ping vẫn đồng bộ bình thường.
- Chạy `python -X utf8 -B tests/benchmark_route.py` để đo 10 đích giả lập, gồm hai đích im lặng. Thêm `--frames` để ghi kết quả JSON ra file. Đặt `PING_SAMPLES` trỏ tới file đó rồi chạy `node tests/route_ui_check.cjs` để đo lúc hiển thị, kiểm tra tín hiệu, vị trí nút và giảm chuyển động.

### Checklist beta138.7 trên mạng thật

- Chạy `tests/next/controller/test_peer_checks.py` qua bộ đơn vị và `node tests/route_ui_check.cjs` trên Edge. Kiểm tra Trace có chặng im lặng, IP sai, agent cũ, thay đổi endpoint, mất kết nối, chu kỳ 10 giây và dừng khi ẩn tab.
- [ ] Thử NAS và Windows trên VPN thật, đối chiếu Trace tối đa 20 chặng, đổi mạng điện thoại và kiểm tra IP công khai cũ biến mất.

- Kiểm tra `tests/next/agent/test_auto_update.py` cho beta → beta, chính thức → chính thức và chặn chính thức tự lên beta.

Thống kê lấy trung bình theo các đích của máy nguồn. p95 dùng thứ hạng gần nhất của độ trễ trung bình từng đích.

- [ ] Dùng máy thử riêng. Sao lưu dữ liệu Controller, cấu hình và dữ liệu từng agent bằng cách có sẵn. Giữ image và bộ cài 137, bảo vệ bản sao lưu như dữ liệu bí mật.
- [ ] Nâng Controller trước, giữ một agent 137 và một agent beta. Kiểm tra đồng bộ cũ, quyền và trạng thái chưa hỗ trợ.
- [ ] Cập nhật cả container NAS dùng làm máy nguồn. Kiểm tra `ping -V` trong container Controller và NAS. Chọn NAS, tạo lượt đo mới và kiểm tra các đích không còn báo **Thiếu lệnh Ping**. Bộ thử hệ thống dùng lệnh giả.
- [ ] Đo hai chiều qua đường trực tiếp, qua Controller và hai đích Internet. Đối chiếu nút ra thực tế và số liệu Ping với phép đo độc lập. Phân biệt số đo và ước lượng.
- [ ] Thử đường trực tiếp bị gián đoạn, relay chậm, đường về lệch, agent offline và đích ngoài quyền. Kiểm tra không đổi route hay tường lửa do phép đo.
- [ ] Kiểm tra p95, mất gói, màu cạnh, menu và màn hình 375 px. Kiểm tra tín hiệu theo lượt đo và tùy chọn giảm chuyển động.
- [ ] Nếu có lỗi, dừng tạo vòng đo. Quay agent thử về 137 bằng bộ cài/image 137 đã giữ, rồi quay Controller về image 137 với thư mục dữ liệu cũ. Kiểm tra đồng bộ và quyền. Các bảng chẩn đoán được thêm riêng. Chỉ phục hồi bản sao lưu nếu cần, sau khi giữ bản dữ liệu hiện tại và xem xét thay đổi phát sinh.

Failover Internet qua VPS (bản 129) không có kịch bản cả-hệ-thống vì WireGuard giả không dựng được punch thật. Logic quyết định (chuyển khi mất đường trực tiếp, quay lại khi có handshake mới, gateway offline hẳn không nhảy vòng, chỉ khi được cấp quyền, đổi exit thủ công lúc đang failover) thử ở `tests/next/agent/test_client_failover.py`; cờ quyền trong cấu hình client ở `tests/next/controller/test_peer_issue.py`. **Chưa kiểm trên CGNAT/symmetric NAT thật.**

## Lỗi đã gặp và chỗ bắt được

| Lỗi | Bài thử |
|---|---|
| Trang web không có khóa đăng ký trong biến môi trường nên mã hóa bằng khóa rỗng | `test_care.test_the_web_page_finds_the_registration_key`, `sign_in`, `copies` |
| Import vòng giữa các module mới | mọi kịch bản; `tests/run.py` |
| Dọn import làm mất tên mà module khác dùng | `static.py` |
| Trang agent của máy chỉ làm client không hiện tốc độ và lưu lượng | `client` |
| Bộ thử tắt nhầm tiến trình của bài khác vì Windows dùng lại số tiến trình | `tests/system/process.py` |
| Chuyển VPS dừng hẳn khi một lần đọc file trạng thái bị từ chối | mọi kịch bản trên Windows (`pretend.busy_files`), `test_mover` |
| Điện thoại giả của bộ thử đưa mã OTP sắp hết hạn, lâu lâu bị từ chối đúng lúc sang nhịp 30 giây | `harness.Phone` |
| Bộ thử chọn port trên 32768, trùng với port tạm của Linux nên lúc đạt lúc không | `harness.free_port` |
| WoL: Windows có Hyper-V bỏ qua card LAN `vEthernet`; bấm hai máy liền nhau thì máy đầu bị quên | `wake`, `test_care` |
| Bấm Thiết bị trên điện thoại thì trang nhảy xuống, che menu | `static.py` (tên mục trùng tên phần tử) |
| API từ chối một trường mới vì chưa khai báo kiểu | `daily` |
| Nhiều gateway thì báo “cấu hình quá dài”, không có mã QR | `tests/next/controller/test_qr.py` |
| API làm xong việc nhưng trả sai kiểu nên trang báo lỗi 500 | `copies` |
| Windows: route tạo trước khi agent khởi động lại không gỡ được | `test_windows.test_route_of_an_earlier_run_is_still_removed` |
| Windows: hai tiến trình đọc và ghi cùng một file thì một bên bị từ chối | `test_suite.test_read_while_it_is_replaced`, mọi kịch bản |
| Máy Windows của GitHub không cài WireGuard | mọi kịch bản `windows` |
| Vừa đổi điện thoại thì mã OTP đúng vẫn bị từ chối | `test_manager.test_codes_of_a_phone`, `sign_in` |
| Dữ liệu gửi lên quá lớn thì kết nối bị cắt, không thấy lý do | `test_suite.test_reason_arrives_although_the_body_was_not_read`, `odd` |
| Hai chương trình cùng mở một cổng web trên Windows | `suite.WebServer`, mọi kịch bản chạy song song |

## Phải thử trên máy thật

WireGuard giả không cho biết những việc này:

- [ ] Route thủ công: máy Windows hoặc laptop mở được `11.11.11.11` sau NAS, và ngừng được khi xóa.
- [ ] Bật máy từ xa (WoL): máy tính thật khởi động. Người dùng đã xác nhận 2026-12-28: qua tunnel, NAS thật phát được gói ra cả LAN. Chưa thử với gateway Windows.
- [ ] Quét QR OTP của agent bằng ứng dụng trên điện thoại.
- [ ] Bật RDP trên máy Windows Pro, vào được từ máy khác trong VPN; tắt thì không vào được nữa.
- [ ] Ở nhà, router không có hairpin NAT: laptop có agent tự nối vào IP LAN của NAS; điện thoại dùng QR có DDNS và bản ghi DNS trên router.
- [ ] Tốc độ trên trang agent và Controller khớp với một lượt tải file lớn.
- [ ] Bấm Thiết bị trên điện thoại thật: menu còn thấy, mọi nút bấm được.
- [ ] Máy mới thay máy cũ: điện thoại nối lại mà không quét QR.
- [ ] Tường lửa DSM và Windows Firewall, NetNat trên Windows.
- [ ] Nút **Cập nhật** trên Windows từ bản trước.

## Việc có thể làm tiếp

- Route thủ công cho máy chỉ làm client.
- Khai mạng LAN một lần cho mỗi gateway, thay cho sửa từng ô AllowedIPs.
- Báo máy đã lên hay chưa sau khi bật từ xa; tìm máy trong LAN để khỏi gõ MAC; hẹn giờ bật.
- Giới hạn thiết bị theo máy đích và port.
- Đổi IP VPN của chính VPS.

# Kiểm tra TCP đồng bộ bền trên dev

- `tests/next/controller/test_sync_stream.py` kiểm tra agent cũ và mới cùng hoạt động, đẩy thay đổi, nối lại, chống phát lại và giới hạn khung.
- `tests/next/agent/test_sync_connection.py` kiểm tra dùng chung kết nối, hết nhịp tim và chờ nối lại.
- Đo mô phỏng cục bộ bằng `tests/bench_sync_stream.py` với `PYTHONPATH` gồm `app/next/agent`, `app/next/controller`, `app/common`. Mặc định 50 agent, mỗi lượt rảnh 40 giây. CPU gồm cả hai đầu mô phỏng. Phép đo chưa gồm WireGuard và cơ sở dữ liệu thật.

## Đèn bắt tay và lưu lượng

- `tests/traffic_light_check.cjs` kiểm tra mất bắt tay, có bắt tay nhưng rảnh, RX hoặc TX tăng riêng lẻ, tốc độ cao/thấp và thời gian làm mượt.
- `tests/route_ui_check.cjs` kiểm tra giao diện 375px và 1100px, sáng/tối, đèn Controller và agent. Chạy bằng `node tests/route_ui_check.cjs` trên máy có Edge.
