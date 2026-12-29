"""Tác nhân cạnh Kong/Keycloak/OPA: gia hạn cert workload và dựng kong.yml (JWKS -> PEM).

Kong OSS không tự lấy JWKS nên việc xoay khóa ký cần bước này. JWKS_OVERLAP bật: hỏi JWKS mỗi 3 s
và nạp mọi khóa đang công bố; tắt: chỉ lấy một lần lúc khởi động (PEM cố định).
"""
import hashlib
import os
import sys
import time

import jwt
import yaml
from cryptography.hazmat.primitives import serialization

from common.flags import on
from common.tokens import REALM_URL
from common.workload import CA, Workload

OUT = "/kong/kong.yml"
MODE = os.environ.get("MODE", "mitigated")


def write(path, text, mode=0o644):
    with open(os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
        f.write(text)
    os.chmod(path + ".new", mode)
    os.replace(path + ".new", path)


def jwks(w):
    r = w.client().get(f"{REALM_URL}/protocol/openid-connect/certs")
    r.raise_for_status()
    pem = {}
    for k in r.json()["keys"]:
        if k.get("use") == "sig" and k.get("alg") == "ES256":
            pem[k["kid"]] = jwt.PyJWK(k).key.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return pem


def render(pems, cert):
    # KONG_JWT chọn mẫu nào; từng cờ còn lại bật/tắt đúng phần của nó.
    t = yaml.safe_load(open(f"/templates/kong.{'mitigated' if on('KONG_JWT') or MODE == 'mitigated' else 'baseline'}.yml"))
    drop = {n for n, f in (("jwt", "KONG_JWT"), ("rate-limiting", "RATE_LIMIT")) if not on(f)}
    for s in t["services"]:
        name = s["name"]
        port = s.pop("url").rsplit(":", 1)[1]
        s |= {"host": name, "port": int(port), "protocol": "https" if on("MTLS_INTERNAL") else "http", "retries": 0}
        if on("MTLS_INTERNAL"):
            s |= {"client_certificate": "7a1c0000-0000-4000-8000-000000000001", "tls_verify": True,
                  "ca_certificates": ["7a1c0000-0000-4000-8000-000000000002"]}
        for r in s["routes"]:
            r["plugins"] = [p for p in r.get("plugins", []) if p["name"] not in drop]
    if on("MTLS_INTERNAL"):
        t["certificates"] = [{"id": "7a1c0000-0000-4000-8000-000000000001",
                              "cert": cert["certificate"], "key": cert["private_key"]}]
        t["ca_certificates"] = [{"id": "7a1c0000-0000-4000-8000-000000000002", "cert": open(CA).read()}]
    if on("KONG_JWT"):
        t["consumers"] = [{"username": "keycloak-sme", "jwt_secrets": [
            {"key": kid, "algorithm": "ES256", "rsa_public_key": pem} for kid, pem in sorted(pems.items())]}]
    return yaml.safe_dump(t, sort_keys=False, allow_unicode=True)


def stamp():
    """Dấu của bộ cờ hiện tại, để Kong chỉ khởi động khi kong.yml đã dựng đúng chế độ."""
    keys = ("KONG_JWT", "RATE_LIMIT", "MTLS_INTERNAL", "JWKS_OVERLAP", "VAULT_POLICY_STRICT")
    return "# flags " + hashlib.sha256(repr([MODE, *(on(k) for k in keys)]).encode()).hexdigest()[:16]


def main():
    if sys.argv[1:] == ["check"]:
        sys.exit(0 if os.path.exists(OUT) and open(OUT).readline().strip() == stamp() else 1)
    w = Workload("edge-agent")
    w.start()
    certs, renew_at, pems, last = {}, 0.0, {}, 0.0
    while True:
        dirty = False
        if time.time() > renew_at:
            try:
                for n in ("kong", "keycloak", "opa"):
                    certs[n] = w.issue(role=n)
                    chain = "\n".join([certs[n]["certificate"], *certs[n]["ca_chain"]]) + "\n"
                    write(f"/tls/{n}/tls.key", certs[n]["private_key"] + "\n", 0o644)
                    write(f"/tls/{n}/tls.pem", chain)
                renew_at = time.time() + (certs["kong"]["expiration"] - time.time()) * 2 / 3
                dirty = True
            except Exception as e:
                print("edge-agent: gia hạn cert lỗi", e, flush=True)
        if not pems or (on("JWKS_OVERLAP") and time.time() - last >= 3):
            try:
                new, last = jwks(w), time.time()
                dirty, pems = dirty or new != pems, new
            except Exception as e:
                print("edge-agent: JWKS lỗi", type(e).__name__, flush=True)
        if dirty and pems and certs:
            write(OUT, stamp() + "\n" + render(pems, certs["kong"]))
            print(f"edge-agent: đã ghi kong.yml, {len(pems)} khóa ký", flush=True)
        time.sleep(1)


if __name__ == "__main__":
    main()
