# Kịch bản demo

Chuẩn bị: `make up`, mở http://localhost:8090. Chạy trước `make demo MODE=baseline` rồi `make demo MODE=mitigated` để có sẵn kết quả dự phòng ở http://localhost:8088.

| Tài khoản | Vai trò |
|---|---|
| `alice` | Nhân viên, công ty A |
| `mai-manager` | Quản lý, công ty A |
| `an-admin` | Quản trị, công ty A (cần OTP khi mở lại tài liệu) |
| `partner-a1` | Đối tác, công ty A, chỉ xem tài liệu đã duyệt |
| `bob` | Nhân viên, công ty B |

Mật khẩu lab và mã OTP hiện tại: `make lab-creds` (mật khẩu được sinh ngẫu nhiên vào `.env` ở lần `make up` đầu tiên). Mở hai người cùng lúc thì dùng thêm một cửa sổ ẩn danh.

## Dùng ứng dụng (5 phút, mitigated)
1. `alice` bấm **Tạo tài liệu**, nhập tên, thông tin cá nhân, đính kèm một tệp PDF, rồi **Gửi duyệt**.
2. `mai-manager` mở **Chờ tôi duyệt**, chọn tài liệu, bấm **Từ chối** và ghi lý do.
3. `alice` thấy lý do, sửa rồi gửi lại. `mai-manager` bấm **Duyệt**.
4. `alice` mở lại tài liệu: nút Sửa không còn, lịch sử có đủ từng bước.
5. `bob` dán địa chỉ của tài liệu đó: bị từ chối.
6. `an-admin` bấm **Mở lại để sửa**: phải nhập OTP mới làm được.

## So sánh hai chế độ (3 phút)
1. `make mode MODE=baseline`. `alice` gõ http://localhost:8090/docs/5: thấy hợp đồng của công ty B.
2. `make mode MODE=mitigated`. Tải lại cùng trang: bị từ chối.
3. Mở http://localhost:8088: bảng A1–A13, sổ rủi ro, audit log.

## Nếu thầy hỏi thêm
- Dữ liệu trong DB có mã hóa thật không: `make app-test` (D2 đọc thẳng cơ sở dữ liệu, D3 sửa 1 bit).
- Token bị lộ: A9 và A11 ở http://localhost:8088.
- Xoay KEK: A8, khoảng 3 giây.
- Thông lượng, CPU và bộ nhớ: `results/throughput_*.csv`, `results/resources_*.csv` (`make bench throughput`).
- Báo động giả của cảnh báo: `results/alert_fp.csv` (`make alert-fp`).
- Thêm client hoặc dịch vụ mới mất bao lâu: `results/onboarding.csv`, các bước ở [runbook.md](runbook.md).

Video quay sẵn kịch bản này: [demo.mp4](demo.mp4).
