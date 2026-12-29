"""Cấu hình Vault (idempotent, chạy lại mỗi lần đổi chế độ): transit KEK, PKI, policy theo workload, AppRole.

VAULT_POLICY_STRICT=true : mỗi dịch vụ một AppRole, policy tối thiểu.
VAULT_POLICY_STRICT=false: đặt root token dùng chung vào volume của mọi dịch vụ (lỗi cấu hình của baseline).
"""
import os
import secrets
import sys

sys.path[:0] = ["/repo/scripts", "/repo/services"]
from common.flags import on  # noqa: E402
from vault_admin import Admin  # noqa: E402

POLICIES = {
    # Chỉ decrypt: DEK mới do bước vận hành (scripts/) tạo, API không cần datakey.
    "document-api": ['path "transit/decrypt/pii-kek" { capabilities = ["update"] }'],
    "approval-api": [],
    "webhook-receiver": ['path "secret/data/webhook/partner" { capabilities = ["read"] }'],
    "edge-agent": [f'path "pki/issue/{n}" {{ capabilities = ["update"] }}' for n in ("kong", "keycloak", "opa")],
}
PKI_ROLES = [*POLICIES, "kong", "keycloak", "opa", "batch-report"]  # batch-report: workload hợp lệ nhưng ngoài allow-list (A10)
SERVICE_UID = 10001


def write(path, text, uid=SERVICE_UID, mode=0o400):
    if os.path.exists(path):
        os.remove(path)
    with open(path, "w") as f:
        f.write(text)
    os.chown(path, uid, uid)
    os.chmod(path, mode)


def main():
    v = Admin()
    mounts = v("GET", "sys/mounts")["data"]
    for path, body in (("transit", {"type": "transit"}), ("secret", {"type": "kv", "options": {"version": "2"}}),
                       ("pki", {"type": "pki", "config": {"max_lease_ttl": "87600h"}})):
        if path + "/" not in mounts:
            v("POST", f"sys/mounts/{path}", body)
    if "file/" not in v("GET", "sys/audit")["data"]:
        v("PUT", "sys/audit/file", {"type": "file", "options": {"file_path": "/logs/vault-audit.jsonl", "mode": "0644"}})
    if "approle/" not in v("GET", "sys/auth")["data"]:
        v("POST", "sys/auth/approle", {"type": "approle"})

    if os.path.exists("/ca-import/bundle.pem"):
        v("POST", "pki/config/ca", {"pem_bundle": open("/ca-import/bundle.pem").read()})
        os.remove("/ca-import/bundle.pem")
        print("vault-init: đã nhập CA vào Vault PKI, xóa khóa CA khỏi volume")
    v("POST", "transit/keys/pii-kek", {"type": "aes256-gcm96"})
    if v("GET", "secret/data/webhook/partner", ok=(404,)) is None:
        v("POST", "secret/data/webhook/partner", {"data": {"hmac_key": secrets.token_hex(32)}})

    for n in PKI_ROLES:
        v("POST", f"pki/roles/{n}", {
            "allowed_domains": [n, "localhost"] if n in ("kong", "keycloak") else [n],
            "allow_bare_domains": True, "allow_subdomains": False, "allow_localhost": False, "allow_ip_sans": False,
            "key_type": "ec", "key_bits": 256, "max_ttl": "24h", "ttl": "24h",
            "server_flag": True, "client_flag": True, "not_before_duration": "30s"})
    for n, rules in POLICIES.items():
        issue = f'path "pki/issue/{n}" {{ capabilities = ["update"] }}'
        v("PUT", f"sys/policies/acl/{n}", {"policy": "\n".join([*rules, issue])})
        v("POST", f"auth/approle/role/{n}", {"token_policies": [n], "token_no_default_policy": False,
                                             "token_ttl": "1h", "token_max_ttl": "4h"})
        d = f"/creds/{n}"
        os.chmod(d, 0o755)
        write(f"{d}/role_id", v("GET", f"auth/approle/role/{n}/role-id")["data"]["role_id"])
        write(f"{d}/secret_id", v("POST", f"auth/approle/role/{n}/secret-id")["data"]["secret_id"])
        if on("VAULT_POLICY_STRICT"):
            if os.path.exists(f"{d}/root-token"):
                os.remove(f"{d}/root-token")
        else:
            write(f"{d}/root-token", open("/vault-boot/root-token").read())
    for n in ("keycloak", "opa"):  # cert đầu tiên; edge-agent lo phần gia hạn
        if not os.path.exists(f"/tls/{n}/tls.pem"):
            c = v("POST", f"pki/issue/{n}", {"common_name": n, "ttl": "24h"})["data"]
            write(f"/tls/{n}/tls.key", c["private_key"] + "\n", mode=0o644)
            write(f"/tls/{n}/tls.pem", "\n".join([c["certificate"], *c["ca_chain"]]) + "\n", mode=0o644)
    print("vault-init: xong, strict =", on("VAULT_POLICY_STRICT"))


main()
