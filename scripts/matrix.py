"""Tắt từng nhóm kiểm soát khỏi mitigated, trích ontology và chạy lại test (khoảng 5 phút).
A12 chỉ chạy ở các cấu hình đụng tới L11; ở cấu hình khác L11 chỉ được đánh giá bằng A8.
Chạy một phần: python scripts/matrix.py L3 L8"""
import os
import subprocess
import sys

from mode import ROOT, switch

GROUPS = {
    "L1": ["CHECK_OWNERSHIP"], "L2": ["CHECK_FUNCTION_ROLE", "REQUIRE_STEP_UP"], "L3": ["USE_RLS", "CHECK_TENANT"],
    "L4": ["VERIFY_JWT_BACKEND", "KONG_JWT"], "L5": ["WEBHOOK_REPLAY_PROTECT"], "L6": ["VAULT_POLICY_STRICT"],
    "L7": ["LOG_REDACT"], "L8": ["TOKEN_EXCHANGE"],
    "L9": ["MTLS_INTERNAL", "CERT_BOUND_TOKEN"],  # không có mTLS thì không có cert để so cnf
    "L10": ["CERT_BOUND_TOKEN"], "L11-1-kek": ["KEY_VERSIONING"], "L11-2-jwks": ["JWKS_OVERLAP"],
    "L11-3-cert": ["CERT_AUTO_RENEW"], "L11-4-vault": ["FAIL_CLOSED_PII"],
}
A12 = {"L11-2-jwks": "test_signing_key_rotation", "L11-3-cert": "test_cert_expiry", "L11-4-vault": "test_vault_down"}


def main():
    out = f"{ROOT}/results/matrix"
    os.makedirs(out, exist_ok=True)
    try:
        for g in sys.argv[1:] or GROUPS:
            switch("mitigated", [f"{f}=false" for f in GROUPS[g]])
            env = {**os.environ, "RUN_TAG": f"no-{g}", "RESULTS_DIR": out}
            subprocess.run([sys.executable, f"{ROOT}/ontology/extract_abox.py"], env=env, check=True)
            tests = [f"{ROOT}/tests/attacks/{f}" for f in sorted(os.listdir(f"{ROOT}/tests/attacks"))
                     if f.startswith("a") and not f.startswith(("a12", "a13"))]
            if g in A12:
                tests.append(f"{ROOT}/tests/attacks/a12_faults.py::{A12[g]}")
            subprocess.run([sys.executable, "-m", "pytest", *tests], env=env, cwd=ROOT)
    finally:
        switch("mitigated")
    subprocess.run([sys.executable, f"{ROOT}/scripts/match.py"], check=True)


if __name__ == "__main__":
    main()
