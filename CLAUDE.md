@AGENTS.md

## Quy tắc dùng MCP wg-suite-context để tiết kiệm token

1. Tra cứu repo luôn qua MCP trước: repo_search để tìm, read_range để đọc đoạn cần thiết. Không đọc nguyên file lớn như main.py, admin_api.py, setup.html, ui.js trừ khi thật cần và đã nói lý do.
2. Trước khi sửa một file, gọi tests_for để biết test liên quan; trước khi xem thay đổi, gọi diff_summary rồi chỉ đọc diff chi tiết của file thật sự liên quan.
3. read_range tối đa 120 dòng mỗi lần; cần thêm thì đọc tiếp đoạn sau, không đọc lại từ đầu.
4. repo_search thu hẹp paths theo thư mục liên quan, không tìm toàn repo khi đã biết khu vực.
5. MCP đọc origin/main đã fetch. Cần bản mới nhất thì git fetch origin trước. Thay đổi chưa commit trên máy không hiện qua MCP, phần đó đọc file trực tiếp nhưng vẫn chỉ đọc đoạn cần.
6. Báo cáo ngắn: kết luận trước, dẫn file:dòng, không dán log dài, không lặp lại nội dung file đã đọc.
7. Khi sửa code, sửa đúng đoạn đã xác định, chạy test liên quan trước, toàn bộ test chỉ khi chuẩn bị phát hành.
8. Nếu MCP trả kết quả bị cắt, thu hẹp truy vấn thay vì tăng giới hạn.
