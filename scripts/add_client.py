"""Onboarding một ứng dụng client mới (web/SPA/BFF) vào Keycloak: public client, Authorization Code + PKCE S256.

Dùng: python scripts/add_client.py <client-id> <redirect-uri> [docs] [approvals]     thêm
      python scripts/add_client.py <client-id> --remove                              gỡ
Không có client secret để quản lý; quyền gọi API nào do scope được gán quyết định."""
import re
import sys

from common_admin import Keycloak

ROLES = ("user", "manager", "admin", "partner")
USAGE = "Dùng: make add-client C=ten-client URI=https://app.example.test/callback [SCOPES=\"docs approvals\"]"


def add(kc, cid, uri, scopes):
    if kc("GET", f"/clients?clientId={cid}"):
        raise SystemExit(f"Client {cid} đã có")
    origin = re.match(r"https?://[^/]+", uri)[0]
    kc("POST", "/clients", json={
        "clientId": cid, "publicClient": True, "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
        "implicitFlowEnabled": False, "fullScopeAllowed": False, "redirectUris": [uri], "webOrigins": [origin],
        "attributes": {"pkce.code.challenge.method": "S256", "access.token.signed.response.alg": "ES256",
                       "post.logout.redirect.uris": origin + "/"},
        "defaultClientScopes": ["basic", "acr", "sme-identity"], "optionalClientScopes": scopes})
    i = kc("GET", f"/clients?clientId={cid}")[0]["id"]
    kc("POST", f"/clients/{i}/scope-mappings/realm", json=[kc("GET", f"/roles/{r}") for r in ROLES])
    return i


def remove(kc, cid):
    for c in kc("GET", f"/clients?clientId={cid}"):
        kc("DELETE", f"/clients/{c['id']}")


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) >= 2 and a[1] == "--remove":
        remove(Keycloak(), a[0])
        print(f"Đã gỡ client {a[0]}")
    elif (len(a) >= 2 and re.fullmatch(r"[a-z0-9][a-z0-9-]{2,40}", a[0]) and re.fullmatch(r"https?://[\w.:-]+(/[\w./-]*)?", a[1])
          and set(a[2:]) <= {"docs", "approvals"}):
        add(Keycloak(), a[0], a[1], a[2:] or ["docs"])
        print(f"Đã tạo client {a[0]}: Authorization Code + PKCE S256, token ES256, scope {' '.join(a[2:] or ['docs'])}, redirect {a[1]}")
    else:
        raise SystemExit(USAGE)
