# PoC NT2205 – Topic 21. Chỉ cần Docker và make.
MODE ?= mitigated
T = docker compose run --rm tools
.DEFAULT_GOAL := help
.PHONY: app-test otp lab-creds add-user add-client add-service onboarding alert-fp throughput help up down reset mode demo test crypto-test ontology matrix bench ablation mttd cost opa-test verify-audit rotate-kek rotate-signing logs ps

help: ## Liệt kê lệnh
	@grep -E '^[a-z-]+:.*##' Makefile | sed -E 's/:.*## /\t/' | expand -t 18

up: ## Dựng toàn bộ stack và dashboard (http://localhost:8088)
	@sh scripts/env.sh
	@docker compose build -q document-api tools
	@$(T) python keycloak/gen_realm.py --write
	@$(T) python scripts/mode.py $(MODE)
	@docker compose restart opa >/dev/null 2>&1   # nạp lại policy vừa sửa
	@docker compose --profile tools up -d --no-build dashboard portal
	@echo "Ứng dụng:  http://localhost:8090"
	@echo "Dashboard: http://localhost:8088"

mode: ## Đổi chế độ: make mode MODE=baseline [F="CỜ=false ..."]
	@$(T) python scripts/mode.py $(MODE) $(F)

demo: ## Đổi chế độ, chạy ontology và A1–A13, in bảng: make demo MODE=baseline
	@$(T) python scripts/mode.py $(MODE)
	@$(T) python ontology/extract_abox.py
	@$(T) pytest; s=$$?; $(T) python scripts/report.py $(MODE); exit $$s

test: ## Chạy test ở chế độ hiện tại: make test [A=a1_bola]
	@$(T) pytest $(if $(A),tests/attacks/$(A).py)

crypto-test: ## Kiểm thử mật mã âm tính C1–C14 (cần mitigated)
	@$(T) pytest tests/crypto

app-test: ## Kiểm thử ứng dụng quản lý tài liệu từ đầu đến cuối (cần mitigated)
	@$(T) pytest tests/app

otp: ## In mã OTP hiện tại cho tài khoản quản trị của lab
	@$(T) python -c "import kc; print(kc.totp())"

lab-creds: ## In mật khẩu tài khoản mẫu và mã OTP hiện tại (lấy từ .env)
	@$(T) python -c "import kc; print('Mật khẩu lab:', kc.PASSWORD); print('Mã OTP hiện tại:', kc.totp())"

add-user: ## Thêm người dùng: make add-user U=ten T_ID=tenant-a R=user|manager|admin|partner
	@$(T) python scripts/add_user.py "$(U)" "$(T_ID)" "$(R)"

add-client: ## Thêm ứng dụng client (PKCE): make add-client C=ten URI=https://app/callback [SCOPES="docs approvals"]
	@$(T) python scripts/add_client.py "$(C)" "$(URI)" $(SCOPES)

add-service: ## Cấp danh tính workload mới trong Vault rồi kiểm: make add-service S=ten-dich-vu
	@$(T) python scripts/add_service.py "$(S)"

ontology: ## Trích ABox, chạy L1–L11 và SHACL
	@$(T) python ontology/extract_abox.py

matrix: ## RQ1: tắt từng nhóm kiểm soát, tính precision/recall (khoảng 7 phút)
	@$(T) python scripts/matrix.py $(L)

bench: ## p50/p95/p99, CPU và bộ nhớ ở cả hai chế độ, 3 lần x 60 s (khoảng 7 phút)
	@for m in baseline mitigated; do $(T) python scripts/mode.py $$m && $(T) python bench/run.py mix || exit 1; done

throughput: ## Thông lượng vòng kín 16 và 64 VU ở cả hai chế độ (khoảng 3 phút)
	@for m in baseline mitigated; do $(T) python scripts/mode.py $$m && $(T) python bench/run.py throughput || exit 1; done

ablation: ## Bearer vs gắn chứng thư; DEK cache vs không
	@$(T) python scripts/mode.py mitigated
	@$(T) python bench/run.py ablation

mttd: ## Thời gian phát hiện của 5 luật cảnh báo, mỗi luật 5 lần (khoảng 2,5 phút)
	@$(T) python scripts/mode.py mitigated
	@$(T) python scripts/mttd.py $(N)

alert-fp: ## Báo động giả: lưu lượng lành tính và 3 tình huống sát ngưỡng (khoảng 2 phút)
	@$(T) python scripts/mode.py mitigated
	@$(T) python scripts/alert_fp.py $(N)

onboarding: ## Đo thời gian và đếm bước onboarding người dùng, client, workload
	@$(T) python scripts/onboarding.py $(N)

cost: ## Ước tính chi phí P1 và complexity score
	@$(T) python bench/cost_complexity.py

opa-test: ## Test policy Rego
	@docker run --rm -v "$(CURDIR)/opa/policies:/p:ro" openpolicyagent/opa:1.23.3-static test /p

verify-audit: ## Kiểm chuỗi băm của audit log
	@$(T) python scripts/verify_audit.py

rotate-kek: ## Xoay KEK và rewrap DEK
	@$(T) python scripts/rotate_kek.py

rotate-signing: ## Xoay khóa ký JWT có chồng lấn
	@$(T) python scripts/rotate_signing.py

ps: ## Trạng thái container
	@docker compose --profile tools ps -a

logs: ## Log container
	@docker compose logs --tail 50

down: ## Tắt stack, giữ dữ liệu
	@docker compose --profile tools down

reset: ## XÓA toàn bộ volume của PoC (dữ liệu tổng hợp) và dựng lại
	@docker compose --profile tools down -v
	@$(MAKE) up
