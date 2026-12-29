"""RQ3: ước tính chi phí P1 (managed, AWS) trên 10 000 request và complexity score của hai chế độ.

Giá lấy ngày 2026-12-28 từ trang giá công khai (URL bên dưới). CHỈ tính phần theo lượt gọi và khóa,
không gồm máy chủ, DB, băng thông, công vận hành. Các tỷ lệ là giả định, sửa ở ASSUME."""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PRICE = {"api_gateway_http_per_million": 1.00, "kms_per_10k": 0.03, "kms_key_month": 1.00, "cognito_m2m_token": 0.00225}
SOURCES = ["https://aws.amazon.com/api-gateway/pricing/", "https://aws.amazon.com/kms/pricing/", "https://aws.amazon.com/cognito/pricing/"]
ASSUME = {"pii_ratio": 0.10, "approval_ratio": 0.05}


def cost(n=10_000):
    c = {"api_gateway": n / 1e6 * PRICE["api_gateway_http_per_million"],
         "kms_decrypt": n * ASSUME["pii_ratio"] / 1e4 * PRICE["kms_per_10k"],
         "token_exchange_as_m2m": n * ASSUME["approval_ratio"] * PRICE["cognito_m2m_token"]}
    return {k: round(v, 4) for k, v in c.items()} | {"total_usd": round(sum(c.values()), 4),
                                                     "fixed_kms_key_usd_month": PRICE["kms_key_month"]}


ITEMS = {  # đếm được trong repo; mỗi mục 1 điểm
    "module tự vận hành": {"baseline": ["Keycloak", "Kong", "PostgreSQL", "Vault"],
                           "mitigated": ["Keycloak", "Kong", "PostgreSQL", "Vault", "OPA", "edge-agent", "alerter"]},
    "loại secret/khóa": {"baseline": ["root token dùng chung", "mật khẩu DB", "khóa ký JWT", "KEK/DEK", "khóa HMAC webhook"],
                         "mitigated": ["AppRole từng workload", "mật khẩu DB", "khóa ký JWT", "KEK/DEK", "khóa HMAC webhook",
                                       "CA nội bộ", "cert workload 24 h", "unseal key"]},
    "kho policy": {"baseline": [], "mitigated": ["Rego", "Vault policy", "RLS", "kong.yml", "Keycloak realm"]},
    "điểm có thể gián đoạn khi xoay": {"baseline": ["KEK"], "mitigated": ["KEK", "khóa ký JWT", "cert workload", "secret_id AppRole"]},
}

if __name__ == "__main__":
    out = {"cost_per_10k_requests": cost(), "assumptions": ASSUME, "prices": PRICE, "sources": SOURCES,
           "complexity": {m: {"score": sum(len(v[m]) for v in ITEMS.values()), "items": {k: v[m] for k, v in ITEMS.items()}}
                          for m in ("baseline", "mitigated")}}
    json.dump(out, open(f"{ROOT}/results/cost_complexity.json", "w"), ensure_ascii=False, indent=1)
    print(json.dumps(out["cost_per_10k_requests"]), {m: v["score"] for m, v in out["complexity"].items()})
