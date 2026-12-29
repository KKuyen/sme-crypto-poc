"""Vận hành: đo thời gian và đếm bước của ba việc onboarding -> results/onboarding.csv. Tạo đối tượng thử rồi gỡ ngay.

Bước tay = số việc người vận hành phải tự làm ngoài lệnh make (sửa file, chuyển mật khẩu tạm...)."""
import csv
import os
import statistics as st
import subprocess
import sys
import time

from add_client import remove as rm_client
from add_service import remove as rm_service
from common_admin import Keycloak
from vault_admin import Admin

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N = int(sys.argv[1]) if len(sys.argv) > 1 else 5
TASKS = [  # tên, lệnh, tham số, bước tay
    ("người dùng", "make add-user", ["scripts/add_user.py", "zz-onb-{i}", "tenant-a", "user"],
     "1: chuyển mật khẩu tạm cho người dùng (đổi ở lần đăng nhập đầu)"),
    ("client (ứng dụng)", "make add-client", ["scripts/add_client.py", "zz-onb-{i}", "https://zz-onb-{i}.example.test/callback", "docs"],
     "1: khai client_id và redirect URI trong ứng dụng"),
    ("workload (dịch vụ), phần Vault", "make add-service", ["scripts/add_service.py", "zz-onb-{i}"],
     "4: vault/init.py, docker-compose.yml, ALLOWED_CALLERS bên nhận, controls.yaml; rồi make up"),
]


def clean(i):
    kc = Keycloak()
    for u in kc("GET", f"/users?username=zz-onb-{i}&exact=true"):
        kc("DELETE", f"/users/{u['id']}")
    rm_client(kc, f"zz-onb-{i}")
    rm_service(Admin(), f"zz-onb-{i}")


rows = []
for name, cmd, argv, manual in TASKS:
    secs = []
    for i in range(N):
        clean(i)
        t = time.time()
        p = subprocess.run([sys.executable, *(a.replace("{i}", str(i)) for a in argv)], cwd=ROOT, capture_output=True, text=True)
        secs.append(time.time() - t)
        clean(i)
        if p.returncode:
            raise SystemExit(f"{cmd}: {p.stdout[-300:]} {p.stderr[-600:]}")
    rows.append({"task": name, "command": cmd, "runs": N, "median_s": round(st.median(secs), 2), "max_s": round(max(secs), 2),
                 "manual_steps": manual})
    print(rows[-1], flush=True)
with open(f"{ROOT}/results/onboarding.csv", "w", newline="") as f:
    w = csv.DictWriter(f, list(rows[0]))
    w.writeheader()
    w.writerows(rows)
