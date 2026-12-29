# Hướng dẫn cho AI sửa dự án này

Đọc hết trang này trước khi sửa. Cách cài và cách dùng: [README.md](README.md). Lý do của từng thay đổi: [CHANGELOG.md](CHANGELOG.md).
Mỗi file Python có vài dòng đầu nói nó làm gì; tin mã nguồn hơn trang này khi hai bên khác nhau.

## Dự án là gì

Quản lý WireGuard bằng trang web, giao diện tiếng Việt.

| Phần | Chạy ở đâu | Việc |
|---|---|---|
| **Controller** | VPS, Docker | Giữ danh sách máy, quyền, config; WireGuard của VPS; cổng đồng bộ TCP (mặc định 9555) |
| **Agent gateway** | NAS (Docker) hoặc Windows | Nhận danh sách peer từ Controller, áp vào WireGuard, chia sẻ LAN và Internet |
| **Agent client** | Windows | Chỉ dùng VPN; tự tải lại config của chính nó |

Một image cho VPS và NAS, chọn bằng `WG_MODE=controller|agent`. Python 3.12, chỉ dùng thư viện chuẩn và `cryptography`; JavaScript thuần, không có bước build cho web.

## Bản đồ mã nguồn

```
app/launch.py            Điểm vào của container: chọn chế độ, đọc biến môi trường, chạy main.py
app/common/              Dùng chung: version, wg_tunnel (tạo interface), wg_forward (forward, NAT),
                         pairing_crypto, suite (máy chủ web, chế độ), latest (hỏi bản mới), guide (trang Hướng dẫn)
app/next/controller/     Controller
app/next/agent/          Agent, cũng là nguồn của agent Windows
windows/app/             Agent Windows: một phần viết tay, phần còn lại được tạo ra
app/windows/             Bản sao của windows/, nằm trong image để Controller phát cho máy Windows. TẠO RA
tools/build_windows.py   Tạo hai phần trên
tests/, windows/tests/   Kiểm thử
```

**Không sửa tay** `app/windows/`, `windows/app/agent/` và các file chép từ `app/common`. Trong `windows/app` chỉ những file này viết tay:
`service.py`, `keep.py`, `wg_forward.py`, `win.py`, `win_adapters.py`, `win_legacy.py`, `win_routes.py`, `win_update.py`.
`Install.ps1`, `Uninstall.ps1` và `README.md` trong `windows/` cũng viết tay.

### Controller: các tiến trình

- `main.py`: trang web, cài đặt, và khởi động hai tiến trình con dưới đây.
- `controller_server.py`: cổng TCP cho agent. Bảng `COMMANDS` là toàn bộ lệnh được nhận.
- `wg_sync.py`: đọc WireGuard vào database, dựng lại những gì trang web đã tạo sau khi máy khởi động lại.

**Ba tiến trình không chung bộ nhớ, và không chung biến môi trường.** Trạng thái cần chia sẻ phải nằm trong database hoặc file. Khóa đăng ký chỉ lấy qua `gateway_keys.shared()`.

| Muốn sửa | Xem |
|---|---|
| Tạo, đổi, khóa thiết bị; config; đổi IP | `peer_issue.py`; xóa hẳn: `peer_removal.py`; link chia sẻ: `peer_share.py` |
| Quyền theo gateway, API `/admin/v1/` | `admin_api.py` |
| Mật khẩu, OTP và yêu cầu hỗ trợ của agent | `agent_password.py` |
| Bản sao lưu của agent, máy mới thay máy cũ | `agent_backup.py` |
| Duyệt máy mới | `agent_enroll.py` (agent: `nas_pair.py`, `nas_join.py`) |
| Đăng ký, danh sách có chữ ký | `modules/agent_registration.py`, `modules/gateway_manager.py` |
| Đồng bộ tức thì | `modules/agent_wait.py` |
| Laptop chế độ client | `modules/client_config.py` (agent: `nas_client.py`) |
| Đổi IP, đổi port UDP của gateway | `gateway_address.py`, `gateway_port.py` (agent: `nas_address.py`, `nas_port.py`) |
| Chuyển sang VPS khác, sao lưu | `mover.py`, `old_state.py`, `modules/agent_move.py` (agent: `nas_move.py`) |
| Khóa đăng ký, khóa riêng của gateway | `gateway_keys.py` (agent: `nas_key.py`) |
| Bật máy từ xa | `wake.py` (agent: `nas_wake.py`) |
| Việc tự chạy: hết hạn thiết bị, sao lưu ngày, cắt nhật ký, báo config trùng | `care.py`, `device_limit.py`, `daily_backup.py`, `shared_config.py` |
| Lưu lượng theo ngày, chẩn đoán | `traffic.py`, `diagnose.py`; trang: `machine.js` |
| Đăng nhập hai lớp, quên mật khẩu | `settings.py`; dùng chung với agent: `app/common/totp.py`, `qr.py`, `reset_password.py` |
| Agent đang dùng giá trị nào, nhật ký | `modules/applied.py`, `modules/agent_sync_ack.py` |
| Trang chính | `ui.html`, `ui.js`, `rules.js`, `peerconfig.js`, `enroll.js` |
| Trang cài đặt và quản lý | `setup.html`; các mục thêm từ bản 113: `extras.js`; dữ liệu gửi kèm trang: `first.js` và `FIRST` trong `main.py` |

### Agent: các tiến trình

- `nas_manager.py`: trang web chính, quản lý interface, và chạy một tiến trình con cho mỗi interface.
- Tiến trình con: `nas_setup.py` khi chưa cài xong, `runner.py` khi đã cài. `runner.py` dùng `gateway_agent.py` để đồng bộ.
- `store.py`: `manager.json` (tài khoản, danh sách interface) và `agent.db` của từng interface.

## Dữ liệu

- Container: `/state`, hoặc `/state/v2` ở máy từng chuyển từ bản rất cũ; `suite.json` ghi thư mục nào đang dùng. Controller có `settings.json`, `web.json`, `data/gateway.db`. Interface do chương trình tạo nằm trong thư mục con `wireguard`.
- Windows: chương trình ở `C:\Program Files\WG Agent`, dữ liệu ở `C:\ProgramData\WG-Agent`, bí mật mã hóa bằng DPAPI.
- Trong database, tên cũ dễ nhầm: bảng `gateways` chứa **mọi** máy, kể cả client. `gateway_peers` là quyền, `issued_peers` và `issued_secrets` là thiết bị tạo trên web.
- Bảng mới tạo bằng `CREATE TABLE IF NOT EXISTS`. Không đổi nghĩa cột cũ: dữ liệu của người dùng phải chạy tiếp sau khi nâng cấp.

## Đồng bộ hoạt động thế nào

1. Agent ký `agent_register_v2` bằng khóa riêng, hoặc khóa đăng ký chung khi Controller chưa chuyển (HMAC-SHA256, có thời gian và nonce), nhận mã phiên dài một giờ. Khóa phiên được hai bên tự tính, không gửi đi.
2. Agent hỏi `agent_export_v3` và nhận danh sách peer có chữ ký, gắn với đúng câu hỏi đó.
3. Agent giữ một câu hỏi mở `agent_wait_v1`. Controller trả lời ngay khi danh sách đổi, từ bản 111 kèm luôn danh sách. Vòng hỏi định kỳ vẫn chạy để dự phòng.
4. Agent lập kế hoạch (`planner.py`), áp dụng (`wg_apply.py`), rồi báo lại giá trị thật.

Client dùng `client_config_v1` và `client_wait_v1` với khóa riêng, không bao giờ có khóa đăng ký.
Lệnh từ Controller như đổi IP, đổi port, chuyển VPS đi trong danh sách có chữ ký. Agent phải tự quay về giá trị cũ khi giá trị mới không tới được VPS.
Dữ liệu ngoài tunnel được ký nhưng không mã hóa, trừ khóa gửi lúc duyệt máy.

## Quy tắc không được phá

- **Agent chỉ xóa peer mà nó đã thêm**, hoặc peer bị xóa hẳn trên Controller. Danh sách rỗng hay sai chữ ký không được làm mất peer.
- **Không động vào interface, rule firewall hay route mà chương trình không tạo.**
- **Tương thích.** Từ bản **126** kênh đồng bộ **bắt buộc mã hóa** và **cắt tương thích** với bản cũ: Controller 126 chỉ nhận agent 126, nên phải nâng Controller và **mọi** agent trong cùng một đợt (máy còn <126 mất đồng bộ tới khi nâng). Dữ liệu cũ trên đĩa vẫn luôn phải đọc được, và khóa đăng ký giữ nguyên (đã kết nạp thì chỉ cần nâng, không kết nạp lại). Các bản **sau** 126 lại giữ tương thích với bản ngay trước (trường mới là tùy chọn; không đổi nghĩa lệnh cũ, chỉ thêm lệnh mới).
- **Không ghi khóa, mật khẩu, token hay link chia sẻ** vào log, thông báo lỗi hoặc câu trả lời API. Mã cài đặt in trong log lúc cài là ngoại lệ có chủ ý.
- File bí mật ghi qua `settings.write_private`, `keep` hoặc hàm có sẵn: thay nguyên file, chỉ chủ đọc được.
- File cài đặt bị hỏng thì dừng, không coi là chưa có, vì khi đó ai cũng tạo được tài khoản quản trị.
- API sai thì trả lỗi 4xx kèm lý do tiếng Việt. Thiếu dữ liệu thì từ chối, không đoán.
- Repo công khai: không đưa vào IP công khai, email, khóa hay thư mục `state` của ai.

## Chỗ dễ sai

- Thêm trường vào danh sách của agent: phải đưa vào `agent_wait.version()`, nếu không agent không được báo ngay khi trường đó đổi.
- Thêm API `POST` ở Controller: khai trong `POSTS` hoặc `INSTALLED_POSTS`, tên hành động trong `WEB_WORDS`, và kiểu của trường không phải chuỗi trong `FLAGS`, `NUMBERS`, `LISTS`. Nếu bỏ trống sẽ bị hiểu ngược thì thêm vào `MUST_SAY`. Ở agent: `ACTIONS` và `DONE` trong `nas_manager.py`.
- `build_windows.py` thay từng đoạn chữ và đòi mỗi đoạn xuất hiện đúng một lần. Sửa agent xong mà nó báo `AssertionError` thì sửa đoạn tương ứng trong công cụ, đừng bỏ kiểm tra. Module mới trong `app/common` phải thêm vào danh sách chép ở đó.
- Windows không có `fcntl`, `iptables`, `ip`. Đổi địa chỉ của tunnel trên Windows phải khởi động lại tunnel. `os.replace` có thể bị từ chối khi file đang được đọc.
- Container chạy `read_only`: chỉ ghi được `/state`, `/tmp`, `/run`.
- Giữ nguyên xuống dòng: `.gitattributes` tắt chuyển đổi. File `.cmd` dùng CRLF, `.ps1` dùng CRLF kèm BOM, còn lại dùng LF.
- Chữ trên trang agent được đổi từ “NAS” sang “máy Windows” khi tạo bản Windows; đọc lại câu ở cả hai bản.
- Đổi chức năng thì xem lại `app/common/guide.js`, trang Hướng dẫn dùng chung cho VPS, NAS và Windows.

## Cách viết

- Chú thích và tên trong mã: tiếng Anh, ngắn, nói lý do. Chữ người dùng thấy: tiếng Việt đơn giản.
- Không thêm thư viện khi thư viện chuẩn làm được. Ưu tiên sửa chỗ có sẵn hơn là thêm lớp mới.
- Mọi việc người dùng làm trên web để lại một dòng log: thành công, hoặc `LỖI` kèm lý do.

## Kiểm thử

Cần Python 3.12+, `cryptography` và Node.js.

```bash
python -X utf8 -B tools/build_windows.py                      # sau mỗi lần sửa app/common hoặc agent
python -X utf8 -B tests/run.py                                # toàn bộ, chạy song song
cd windows && python -X utf8 -B -m unittest discover tests    # chỉ trên Windows, không đổi gì trên máy
sudo bash tests/relay_netns.sh                                # Linux: WireGuard và iptables thật
```

- Chạy một nhóm: xem cách `tests/run.py` đặt `PYTHONPATH`. Controller và agent có module trùng tên, không chạy chung một tiến trình.
- Sửa lỗi thì thêm test bắt được lỗi đó. Đồng bộ và quyền: thử mã agent thật với mã Controller thật, như `test_client.py`, `test_agent_enroll.py`.
- Trang web không có test tự động trong trình duyệt. Sửa `.html` hoặc `.js` thì mở trang và thử, cả màn hình hẹp.
- WireGuard giả trong test không chứng minh được mạng thật. Nói rõ phần nào chưa thử trên máy thật.
- Không chạy `Install.cmd` hay `Install.ps1` trên máy đang làm việc để thử.

Danh sách kịch bản phải thử trước khi phát hành, và cách chạy cả hệ thống bằng WireGuard giả: [TESTING.md](TESTING.md). Thêm tính năng thì thêm dòng ở đó.

## Phát hành

Chỉ làm khi chủ dự án yêu cầu.

1. Đổi số bản ở `app/common/version.py`, `README.md`, `compose.yml`, `compose.test-nas.yml`, `compose.test-vps.yml`, `windows/README.md`; thêm mục trong `CHANGELOG.md`.
2. Chạy `build_windows.py` rồi toàn bộ test.
3. Commit `WG Suite NNN`, đẩy `main`, đợi workflow `test` xanh.
4. Gắn tag `vNNN` và đẩy tag. Workflow `release` kiểm tra số bản, build amd64 và arm64, đẩy Docker Hub `lht99/wg-suite:NNN` và `latest`, tạo GitHub Release.
5. Kiểm tra Release và Docker Hub đã có bản mới rồi mới báo xong.

Người dùng nâng VPS trước, sau đó tới NAS và Windows.

## Chưa có

- Đổi IP VPN của chính VPS.
- Mã hóa câu trả lời khi laptop hỏi VPS qua địa chỉ công khai; hiện chỉ có chữ ký.
- Route thủ công cho máy chỉ làm client; hiện chọn dải trên Controller.
- Thông báo ra ngoài, ví dụ Telegram.
