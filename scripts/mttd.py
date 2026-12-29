"""T7: kích hoạt từng luật cảnh báo N lần (mặc định 5), đo thời gian phát hiện (MTTD) -> results/mttd.csv. Cần mode mitigated."""
import csv
import os
import statistics as st
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "attacks"))
from a5_webhook import PATH, signed  # noqa: E402
from a6_vault_policy import _dek  # noqa: E402
from lib import ROOT, call, probe, token, wait_alert  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 else 5


def replay():
    _, raw, h = signed()
    for _ in range(2):
        call("POST", PATH, content=raw, headers=h)


dek = _dek()
RULES = {
    "R1": ("dò BOLA, 5 lần 403/phút", lambda: [call("GET", f"/docs/{i}", token("alice")) for i in range(5, 10)]),
    "R2": ("webhook replay", replay),
    "R3": ("Vault decrypt từ workload lạ", lambda: probe("approval-api", op="vault", method="POST",
                                                         path="transit/decrypt/pii-kek", body={"ciphertext": dek})),
    "R4": ("token không hợp lệ", lambda: call("GET", "/docs/1", token("alice")[:-4] + "AAAA")),
    "R5": ("quản trị thiếu step-up", lambda: call("POST", "/approvals/3/reopen", token("an-admin", "approvals"))),
}
got = {r: [] for r in RULES}
for i in range(N):
    time.sleep(21)  # qua thời gian im lặng 20 s của cảnh báo từ lần trước
    for r, (_, fire) in RULES.items():
        t0 = time.time()
        fire()
        got[r].append(wait_alert(r, t0))
    print(f"lần {i + 1}/{N}:", {r: v[-1] for r, v in got.items()}, flush=True)
rows = []
for r, (name, _) in RULES.items():
    ok = [x for x in got[r] if x != ""]
    rows.append({"rule": r, "name": name, "runs": N, "missed": N - len(ok), "mttd_s": round(st.median(ok), 2) if ok else "",
                 "min_s": min(ok) if ok else "", "max_s": max(ok) if ok else ""})
with open(f"{ROOT}/results/mttd.csv", "w", newline="") as f:
    w = csv.DictWriter(f, list(rows[0]))
    w.writeheader()
    w.writerows(rows)
for x in rows:
    print(x)
sys.exit(any(x["missed"] for x in rows))
