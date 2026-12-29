"""Thêm người dùng thật vào Keycloak. Mật khẩu tạm in một lần, phải đổi ở lần đăng nhập đầu."""
import re
import secrets
import sys

from common_admin import Keycloak
from gen_realm import TENANTS

u, t, r = sys.argv[1:4]
if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,30}", u) or t not in TENANTS or r not in ("user", "manager", "admin", "partner"):
    raise SystemExit("Dùng: make add-user U=ten-dang-nhap T_ID=tenant-a|tenant-b|tenant-c R=user|manager|admin|partner")
kc, pw = Keycloak(), secrets.token_urlsafe(9)
kc("POST", "/users", json={"username": u, "enabled": True, "emailVerified": True, "email": f"{u}@example.test", "firstName": u,
                           "lastName": t, "attributes": {"tenant_id": [t]}, "requiredActions": ["CONFIGURE_TOTP"] if r == "admin" else [],
                           "credentials": [{"type": "password", "value": pw, "temporary": True}]})
i = kc("GET", f"/users?username={u}&exact=true")[0]["id"]
kc("POST", f"/users/{i}/role-mappings/realm", json=[kc("GET", f"/roles/{r}")])
print(f"Đã tạo {u} ({r}, {t}). Mật khẩu tạm: {pw}")
