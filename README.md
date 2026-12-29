# NT2205 – Topic 21: Token hợp lệ ≠ hành động được phép

Đồ án môn NT2205 Mật mã học, Capstone Project 21: kiến trúc mật mã, xác thực, ủy quyền và kiểm soát truy cập cho hệ thống Cloud/API của doanh nghiệp vừa và nhỏ.

Ứng dụng quản lý tài liệu cho nhiều công ty dùng chung: đăng nhập, soạn hợp đồng, đính kèm tệp, gửi duyệt, tra lịch sử. Hệ thống chạy được ở hai chế độ, `baseline` (thiếu kiểm soát) và `mitigated`, để so cùng một bộ tấn công.

- **http://localhost:8090**: ứng dụng quản lý tài liệu
- **http://localhost:8088**: trang kiểm thử, kết quả tấn công và audit log
- Báo cáo: [report/NT2205_Topic21_BaoCao.pdf](report/NT2205_Topic21_BaoCao.pdf) · Video demo: [docs/demo.mp4](docs/demo.mp4)

```sh
make up                     # khoảng 1 phút khi đã có image; lần đầu sinh .env và realm Keycloak
make lab-creds              # mật khẩu tài khoản mẫu và mã OTP hiện tại
make demo MODE=baseline     # L1–L11 khớp, tấn công lọt
make demo MODE=mitigated    # không luật nào khớp, tấn công bị chặn
make crypto-test            # kiểm thử mật mã âm tính C1–C14
make app-test               # kiểm thử ứng dụng D1–D9
make help                   # các lệnh khác
```

Cần Docker (khoảng 3 GB RAM trống) và `make`. Cổng 8000, 8080, 8088, 8090, 8443 phải trống. Tài khoản mẫu và các bước dùng thử: [docs/demo.md](docs/demo.md); vận hành: [docs/runbook.md](docs/runbook.md). 1.000 tài liệu có sẵn là dữ liệu tổng hợp; tài liệu bạn tạo có số từ 1001. Đây là bản lab, chưa dùng cho hợp đồng thật.

Kho mã không chứa mật khẩu hay khóa nào. `scripts/env.sh` sinh ngẫu nhiên mật khẩu DB, Keycloak và tài khoản mẫu vào `.env` ở lần `make up` đầu tiên; `keycloak/realm-sme.json` được sinh từ đó. Cả hai file đều nằm trong `.gitignore`.

## Kiến trúc

![Luồng dữ liệu F0–F9 trên kiến trúc triển khai](docs/diagrams/dataflow.svg)

![Phân cấp khóa và thông tin xác thực](docs/diagrams/keys.svg)

Hai hình sinh từ `docs/diagrams/build.py`.

## Phiên bản
Keycloak 26.8.4 · Kong 3.9.5 · OPA 1.23.3 · Vault 2.2.3 · PostgreSQL 17 · k6 2.4.0 · Python 3.13.18

## Kết quả đo (Apple Silicon 10 nhân, Docker 7,7 GB)

Đo ngày 29/12/2026, trừ RQ1, ablation và chi phí đo ngày 28/12/2026. Số thô ở `results/`.

| | baseline | mitigated |
|---|---|---|
| Ca test đúng thiết kế | 35/35 | 36/36 |
| Luật ontology khớp | L1–L11 | không |
| p50 / p95 / p99 qua Kong (60 req/s, trung vị 3 lần × 60 s) | 2,4 / 5,5 / 7,1 ms | 3,6 / 6,9 / 9,2 ms |
| Thông lượng vòng kín 16 VU (tắt giới hạn tốc độ) | 1.644 req/s | 573 req/s |
| CPU trung bình cả stack ở 60 req/s (100% = 1 nhân) | 51% | 64% |
| Bộ nhớ đỉnh cả stack ở 60 req/s | 1.479 MiB | 1.621 MiB |
| Complexity score | 10 | 24 |

- **RQ1.** Chỉ so baseline và mitigated thì precision và recall đều bằng 1, nhưng phép thử đó quá dễ. Khi tắt từng nhóm kiểm soát (14 cấu hình), cả hai là 0,933:
  - FP, tắt Token Exchange: L8 khớp nhưng tấn công không lọt, vì Document API vẫn kiểm `aud`. Đổi lại chức năng duyệt hỏng.
  - FN, tắt kiểm token: L8 không khớp dù Document API nhận nguyên token người dùng. L8 chỉ xét bên gọi, chưa xét bên nhận.
  - A12 chỉ chạy ở ba cấu hình L11 liên quan; ở các cấu hình khác L11 được chấm bằng A8.
- **Thông lượng.** Ở tải nhẹ kiểm soát chỉ thêm khoảng 1,3 ms p50. Khi ép đến bão hòa thì mitigated còn khoảng một phần ba baseline; nút cổ chai ở cả hai chế độ là Document API (một tiến trình Python, hơn 100% CPU), mitigated thêm OPA và Kong. Máy phát tải chạy cùng máy, mỗi mức đo một lần 20 giây.
- **Token gắn chứng thư.** Token bị lộ phát lại được với bearer (200), bị chặn khi gắn cert (401). Chênh lệch độ trễ nằm trong mức dao động giữa các lần đo.
- **DEK.** Hỏi Vault mỗi lần tốn thêm khoảng 1,1 ms p50 so với cache 60 giây.
- **Phát hiện.** Năm luật cảnh báo, mỗi luật 5 lần: trung vị 0,35 đến 0,51 giây, không lần nào sót. 344 yêu cầu lành tính không gây cảnh báo nào, nhưng ba tình huống lành tính sát ngưỡng (token hết hạn tự nhiên, bấm 5 liên kết cũ, đối tác gửi lại webhook) đều kích hoạt cảnh báo: `results/alert_fp.csv`.
- **Onboarding.** Thêm người dùng hoặc client: một lệnh dưới 1 giây và 1 bước tay. Thêm workload: một lệnh cho phần Vault và 4 chỗ sửa cấu hình: `results/onboarding.csv`.
- **Chi phí P1 (AWS).** Khoảng 1,14 USD / 10 000 request, gần như toàn bộ là phí token M2M với giả định 5% request cần đổi token. Chưa gồm máy chủ, DB, nhân công. Đơn giá và giả định: `bench/cost_complexity.py`.

## Khác với bản kế hoạch, và lý do
1. **AAD.** `key_version` là phiên bản DEK, không phải phiên bản KEK. Nếu AAD chứa phiên bản KEK thì rewrap làm hỏng tag và phải mã hóa lại toàn bộ PII.
2. **Step-up.** Keycloak đặt lại `acr=pwd` khi đổi token, nên `acr=mfa` được kiểm tại Approval API trên token gốc.
3. **`act`.** Keycloak không tự sinh `act`; claim này do một mapper cố định của client `approval-api` thêm vào. Chỉ client đó, xác thực bằng cert, mới xin được token này.
4. **Vault** dùng file storage thay cho dev mode, để khởi động lại không mất KEK. Unseal key nằm trên volume riêng, chỉ chấp nhận được trong lab.
5. **Document API chỉ có quyền `decrypt`**, không có `datakey`, vì DEK do bước vận hành tạo.
6. **Tài liệu tenant khác và tài liệu không tồn tại đều trả 403**, để không lộ id.
7. **A12, cert hết hạn** bỏ qua ở baseline vì không có mTLS.

## Rủi ro còn lại
- Container `tools` và `dashboard` giữ `docker.sock` và root token Vault: tương đương quyền root trên máy. Không đưa vào production.
- Vault và Keycloak là điểm tập trung, chưa có HA. Keycloak chạy `start-dev`; trình duyệt nói chuyện qua HTTP localhost.
- Portal giữ phiên trong bộ nhớ: khởi động lại là phải đăng nhập lại. Portal bị chiếm thì các phiên đang mở bị lộ.
- Tệp tải lên chưa được quét mã độc; tên tài liệu và tên tệp chưa mã hóa.
- Đường tới PostgreSQL và Vault có TLS nhưng xác thực client bằng mật khẩu/AppRole, không phải mTLS.
- Chuỗi băm audit không phát hiện việc cắt phần đuôi nếu không neo băm cuối ở nơi khác.
- Luật cảnh báo chưa phân biệt token hết hạn tự nhiên với token giả, hay đối tác gửi lại webhook với kẻ phát lại.
- Tài khoản mẫu dùng chung một mật khẩu và một khóa OTP (nằm trong `.env`); chỉ hợp cho lab.
- Chưa có egress allowlist chống SSRF (R8), HSM và PQC.
