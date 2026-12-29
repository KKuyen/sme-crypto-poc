# Runbook cho SME

Mọi lệnh chạy ở thư mục gốc repo. Người vận hành là người có quyền Docker trên máy chủ.

| Việc | Lệnh | Kiểm lại |
|---|---|---|
| Dựng stack | `make up` | `make ps`: các dịch vụ healthy |
| Thêm người dùng | `make add-user U=ten T_ID=tenant-a R=user` | In mật khẩu tạm; người dùng đổi ở lần đăng nhập đầu |
| Thêm ứng dụng client | `make add-client C=ten URI=https://app/callback` | Đăng nhập thử bằng ứng dụng đó; xem mục Onboarding |
| Thêm workload (dịch vụ) | `make add-service S=ten-dich-vu` | Lệnh tự thử: xin cert 200, giải mã PII 403; xem mục Onboarding |
| Xem mật khẩu tài khoản mẫu | `make lab-creds` | Chỉ có trong `.env` của máy này |
| Xoay KEK (định kỳ hoặc nghi lộ) | `make rotate-kek` | `make test A=a8_kek_rotation` |
| Xoay khóa ký JWT | `make rotate-signing` | Đăng nhập lại và gọi `/docs/1` |
| Kiểm audit log bị sửa | `make verify-audit` | "chuỗi nguyên vẹn" |
| Tắt / dựng lại, giữ dữ liệu | `make down` / `make up` | Vault tự mở niêm phong |

## Onboarding
Số đo ở `results/onboarding.csv` (`make onboarding`), bước tay là việc phải tự làm ngoài lệnh.

| Đối tượng | Lệnh | Bước tay |
|---|---|---|
| Người dùng | `make add-user U=ten T_ID=tenant-a R=user` | 1: chuyển mật khẩu tạm. Admin bị buộc cài OTP ở lần đăng nhập đầu |
| Ứng dụng client | `make add-client C=ten URI=https://app/callback SCOPES="docs approvals"` | 1: khai `client_id` và redirect URI trong ứng dụng |
| Workload | `make add-service S=ten-dich-vu` | 4, xem dưới |

**Client.** Lệnh tạo public client chỉ dùng Authorization Code + PKCE S256, token ES256, không bật direct grant, không có client secret. Scope quyết định client xin được token cho API nào: `docs` cho Document API, `approvals` cho Approval API. Gỡ: `docker compose run --rm tools python scripts/add_client.py <ten> --remove`.

**Workload.** Lệnh tạo trong Vault một role PKI (chỉ cấp cert có SAN đúng tên dịch vụ, 24 giờ), một policy chỉ cho xin cert của chính nó, và một AppRole; rồi đăng nhập bằng danh tính mới để thử. Workload mới không có quyền `transit/decrypt`. Bốn việc còn lại:
1. `vault/init.py`: thêm tên dịch vụ vào `POLICIES` để lần dựng lại vẫn có.
2. `docker-compose.yml`: thêm khối dịch vụ, volume `cred-<ten>:/creds`, gắn volume đó vào `vault-init`.
3. Thêm tên vào `ALLOWED_CALLERS` của đúng dịch vụ mà nó được gọi. Không thêm thì bắt tay mTLS bị ngắt (A10).
4. `manifests/controls.yaml`: khai kênh mới trong `channels` để ontology kiểm L9.

Sau đó `make up` và `make demo MODE=mitigated`. Gỡ: `docker compose run --rm tools python scripts/add_service.py <ten> --remove`.

## Xoay KEK
1. `transit/keys/pii-kek/rotate` tạo phiên bản mới.
2. `transit/rewrap` bọc lại DEK của từng tenant. Dữ liệu PII không phải mã hóa lại.
3. Chỉ sau khi rewrap xong mới nâng `min_decryption_version`. Làm bước 3 trước bước 2 là mất quyền đọc dữ liệu cũ (A8 ở baseline).

Rollback: `docker compose run --rm tools python scripts/rotate_kek.py rollback`.

## Xoay khóa ký JWT
1. Công bố khóa mới trong JWKS ở trạng thái passive.
2. Chờ 8 giây để Kong và API nạp JWKS (edge-agent hỏi mỗi 3 giây).
3. Cho khóa mới ký, khóa cũ chuyển sang passive. Khóa cũ bị gỡ ở lần xoay kế tiếp.

Nghi khóa ký bị lộ: `docker compose run --rm tools python scripts/rotate_signing.py --no-overlap`. Token cũ hết hiệu lực; Kong có thể từ chối token mới trong khoảng 3 giây.

## Cert workload
Sống 24 giờ, tự gia hạn ở 2/3 thời hạn. Vault ngừng quá 8 giờ thì cert bắt đầu hết hạn và các API không gọi được nhau.

## Sự cố
| Dấu hiệu | Hành vi đúng thiết kế | Xử lý |
|---|---|---|
| Vault ngừng | `/pii` trả 503, endpoint khác vẫn chạy | `docker start sme-poc-vault-1` |
| Keycloak ngừng | Token còn hạn vẫn đọc được; đăng nhập và duyệt trả 503 | `docker start sme-poc-keycloak-1` |
| OPA ngừng | API trả 503, không tự cho qua | `docker start sme-poc-opa-1` |
| Cảnh báo R3 (Vault decrypt lạ) | Workload khác Document API đã mở DEK | Thu hồi secret_id, xoay KEK |

## Thu hồi
- Người dùng: tắt tài khoản ở Keycloak. Access token đã phát còn dùng được tối đa 5 phút.
- Workload: `vault write -f auth/approle/role/<tên>/secret-id/destroy` rồi khởi động lại dịch vụ.
