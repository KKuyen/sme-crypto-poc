"""Sinh keycloak/realm-sme.json (tất định: cùng đầu vào -> cùng file).

Chạy: make up (gọi python keycloak/gen_realm.py --write). File sinh ra không đưa vào git vì chứa
mật khẩu và khóa OTP của tài khoản mẫu; hai giá trị đó lấy từ .env (LAB_PASSWORD, LAB_TOTP_SECRET),
do scripts/env.sh sinh ngẫu nhiên. Keycloak băm lại bằng Argon2 khi nhập realm.
"""
import json
import os
import sys
import uuid

NS = uuid.UUID("6f1f7c0e-2205-4a21-9d21-000000002205")
TENANTS = ["tenant-a", "tenant-b", "tenant-c"]


# Ứng dụng quản lý tài liệu (BFF ở cổng 8090). configure.py cũng dùng để thêm vào realm đã có.
PORTAL = {"clientId": "docs-portal", "name": "Quản lý tài liệu", "publicClient": True, "standardFlowEnabled": True,
          "directAccessGrantsEnabled": False, "fullScopeAllowed": False,
          "redirectUris": ["http://localhost:8090/callback"], "webOrigins": [],
          "attributes": {"pkce.code.challenge.method": "S256",
                         "post.logout.redirect.uris": "http://localhost:8090/",
                         "access.token.signed.response.alg": "ES256"},
          "defaultClientScopes": ["basic", "acr", "sme-identity"], "optionalClientScopes": ["docs", "approvals"]}


def lab(name: str) -> str:
    v = os.environ.get(name, "")
    if not v or v == "CHANGE_ME":
        raise SystemExit(f"Thiếu {name}. Chạy `make up` để scripts/env.sh sinh .env")
    return v


def uid(name: str) -> str:
    return str(uuid.uuid5(NS, name))


def users():
    """100 user: 3 tenant x (1 admin, 3 manager, 2 partner, còn lại user)."""
    out = [
        ("alice", "tenant-a", "user"), ("mai-manager", "tenant-a", "manager"),
        ("an-admin", "tenant-a", "admin"), ("bob", "tenant-b", "user"),
        ("binh-manager", "tenant-b", "manager"), ("ba-admin", "tenant-b", "admin"),
        ("carol", "tenant-c", "user"), ("chi-manager", "tenant-c", "manager"),
        ("cuong-admin", "tenant-c", "admin"),
    ]
    for t in TENANTS:
        s = t[-1]
        out += [(f"manager-{s}{i}", t, "manager") for i in (1, 2)]
        out += [(f"partner-{s}{i}", t, "partner") for i in (1, 2)]
    i = 0
    while len(out) < 100:
        t = TENANTS[i % 3]
        out.append((f"user-{t[-1]}{i // 3 + 1:02d}", t, "user"))
        i += 1
    return out


def user_rep(name, tenant, role):
    creds = [{"type": "password", "value": lab("LAB_PASSWORD"), "temporary": False}]
    if role == "admin":
        creds.append({
            "type": "otp", "userLabel": "lab-totp",
            "secretData": json.dumps({"value": lab("LAB_TOTP_SECRET")}),
            "credentialData": json.dumps({"subType": "totp", "digits": 6, "counter": 0,
                                          "period": 30, "algorithm": "HmacSHA1"}),
        })
    return {"id": uid(name), "username": name, "enabled": True, "emailVerified": True,
            "email": f"{name}@example.test", "firstName": name, "lastName": tenant,
            "attributes": {"tenant_id": [tenant]}, "realmRoles": [role], "credentials": creds}


def aud_scope(name, audience):
    return {"name": name, "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"},
            "protocolMappers": [{
                "name": f"aud-{audience}", "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {"included.custom.audience" if audience == "webhook" else "included.client.audience": audience,
                           "access.token.claim": "true", "id.token.claim": "false"}}]}


def flows():
    """browser flow theo mức LoA: 1 = mật khẩu (acr=pwd), 2 = thêm OTP (acr=mfa)."""
    def ex(prio, req, auth=None, flow=None, cfg=None):
        d = {"priority": prio, "requirement": req, "userSetupAllowed": False,
             "authenticatorFlow": flow is not None}
        if auth:
            d["authenticator"] = auth
        if flow:
            d["flowAlias"] = flow
        if cfg:
            d["authenticatorConfig"] = cfg
        return d

    def fl(alias, exs, top=False):
        return {"alias": alias, "description": alias, "providerId": "basic-flow",
                "topLevel": top, "builtIn": False, "authenticationExecutions": exs}
    f = [
        fl("sme-browser", [ex(10, "ALTERNATIVE", auth="auth-cookie"),
                           ex(20, "ALTERNATIVE", flow="sme-forms")], top=True),
        fl("sme-forms", [ex(10, "CONDITIONAL", flow="sme-loa1"),
                         ex(20, "CONDITIONAL", flow="sme-loa2")]),
        fl("sme-loa1", [ex(10, "REQUIRED", auth="conditional-level-of-authentication", cfg="loa1"),
                        ex(20, "REQUIRED", auth="auth-username-password-form")]),
        fl("sme-loa2", [ex(10, "REQUIRED", auth="conditional-level-of-authentication", cfg="loa2"),
                        ex(20, "REQUIRED", auth="auth-otp-form")]),
    ]
    c = [{"alias": "loa1", "config": {"loa-condition-level": "1", "loa-max-age": "36000"}},
         {"alias": "loa2", "config": {"loa-condition-level": "2", "loa-max-age": "300"}}]
    return f, c


def realm():
    fl, cfg = flows()
    basic = ["basic", "acr", "sme-identity"]
    return {
        "realm": "sme", "enabled": True, "sslRequired": "none",
        "registrationAllowed": False, "resetPasswordAllowed": False,
        "bruteForceProtected": True, "failureFactor": 10, "waitIncrementSeconds": 30,
        "maxFailureWaitSeconds": 60, "quickLoginCheckMilliSeconds": 0,
        "defaultSignatureAlgorithm": "ES256",
        "accessTokenLifespan": 300, "revokeRefreshToken": True, "refreshTokenMaxReuse": 0,
        "ssoSessionIdleTimeout": 1800, "passwordPolicy": "hashAlgorithm(argon2)",
        "otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA1", "otpPolicyDigits": 6,
        "otpPolicyPeriod": 30, "otpPolicyCodeReusable": True,
        "attributes": {"acr.loa.map": json.dumps({"pwd": 1, "mfa": 2})},
        "eventsEnabled": True,
        "roles": {"realm": [{"name": r} for r in ("user", "manager", "admin", "partner")]},
        "users": [user_rep(*u) for u in users()],
        "authenticationFlows": fl, "authenticatorConfig": cfg, "browserFlow": "sme-browser",
        "clientScopes": [
            aud_scope("docs", "document-api"),
            aud_scope("approvals", "approval-api"),
            aud_scope("doc:update-state", "document-api"),
            {"name": "sme-identity", "protocol": "openid-connect",
             "attributes": {"include.in.token.scope": "false"},
             "protocolMappers": [
                 {"name": "tenant_id", "protocol": "openid-connect",
                  "protocolMapper": "oidc-usermodel-attribute-mapper",
                  "config": {"user.attribute": "tenant_id", "claim.name": "tenant_id",
                             "jsonType.label": "String", "access.token.claim": "true",
                             "id.token.claim": "true"}},
                 {"name": "roles", "protocol": "openid-connect",
                  "protocolMapper": "oidc-usermodel-realm-role-mapper",
                  "config": {"claim.name": "roles", "multivalued": "true",
                             "jsonType.label": "String", "access.token.claim": "true"}},
                 {"name": "username", "protocol": "openid-connect",
                  "protocolMapper": "oidc-usermodel-attribute-mapper",
                  "config": {"user.attribute": "username", "claim.name": "preferred_username",
                             "jsonType.label": "String", "access.token.claim": "true"}}]},
            {"name": "basic", "protocol": "openid-connect",
             "attributes": {"include.in.token.scope": "false"},
             "protocolMappers": [
                 {"name": "sub", "protocol": "openid-connect",
                  "protocolMapper": "oidc-sub-mapper", "config": {"access.token.claim": "true"}},
                 {"name": "auth_time", "protocol": "openid-connect",
                  "protocolMapper": "oidc-usersessionmodel-note-mapper",
                  "config": {"user.session.note": "AUTH_TIME", "claim.name": "auth_time",
                             "jsonType.label": "long", "access.token.claim": "true"}}]},
            {"name": "acr", "protocol": "openid-connect",
             "attributes": {"include.in.token.scope": "false"},
             "protocolMappers": [
                 {"name": "acr", "protocol": "openid-connect", "protocolMapper": "oidc-acr-mapper",
                  "config": {"access.token.claim": "true", "id.token.claim": "true"}}]},
        ],
        "clients": [
            {"clientId": "web-app", "publicClient": True, "standardFlowEnabled": True,
             "directAccessGrantsEnabled": False, "fullScopeAllowed": False,
             "redirectUris": ["http://localhost:8088/callback"],
             "webOrigins": ["http://localhost:8088"],
             "attributes": {"pkce.code.challenge.method": "S256",
                            "post.logout.redirect.uris": "http://localhost:8088/callback",
                            "access.token.signed.response.alg": "ES256"},
             "defaultClientScopes": basic, "optionalClientScopes": ["docs", "approvals"]},
            PORTAL,
            {"clientId": "test-harness", "publicClient": True, "standardFlowEnabled": False,
             "directAccessGrantsEnabled": True, "fullScopeAllowed": False,
             "description": "CHỈ LAB: cấp token sống 2 s để thử A4 (token hết hạn)",
             "attributes": {"access.token.lifespan": "2",
                            "access.token.signed.response.alg": "ES256"},
             "defaultClientScopes": basic, "optionalClientScopes": ["docs", "approvals"]},
            {"clientId": "document-api", "publicClient": False, "standardFlowEnabled": False,
             "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False,
             "defaultClientScopes": [], "optionalClientScopes": []},
            {"clientId": "approval-api", "publicClient": False, "standardFlowEnabled": False,
             "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False,
             "fullScopeAllowed": False, "clientAuthenticatorType": "client-x509",
             "attributes": {"x509.subjectdn": "CN=approval-api", "x509.casubjectdn": "CN=SME Lab Root CA",
                            "x509.allow.regex.pattern.comparison": "false",
                            "standard.token.exchange.enabled": "true",
                            "tls.client.certificate.bound.access.tokens": "true",
                            "access.token.lifespan": "120",
                            "access.token.signed.response.alg": "ES256"},
             "protocolMappers": [
                 {"name": "act", "protocol": "openid-connect",
                  "protocolMapper": "oidc-hardcoded-claim-mapper",
                  "config": {"claim.name": "act", "claim.value": "{\"sub\":\"approval-api\"}",
                             "jsonType.label": "JSON", "access.token.claim": "true"}}],
             "defaultClientScopes": basic, "optionalClientScopes": ["doc:update-state"]},
        ],
        "scopeMappings": [{"client": c, "roles": ["user", "manager", "admin", "partner"]}
                          for c in ("web-app", "docs-portal", "test-harness", "approval-api")],
        "components": {
            "org.keycloak.keys.KeyProvider": [
                {"name": "ecdsa-p256", "providerId": "ecdsa-generated",
                 "config": {"priority": ["200"], "enabled": ["true"], "active": ["true"],
                            "ecdsaEllipticCurveKey": ["P-256"]}},
                {"name": "aes", "providerId": "aes-generated", "config": {"priority": ["100"]}},
                {"name": "hmac", "providerId": "hmac-generated",
                 "config": {"priority": ["100"], "algorithm": ["HS512"]}}],
            "org.keycloak.userprofile.UserProfileProvider": [
                {"providerId": "declarative-user-profile",
                 "config": {"kc.user.profile.config": [json.dumps({
                     "attributes": [{"name": n, "permissions": {"view": ["admin", "user"], "edit": ["admin"]}}
                                    for n in ("username", "email", "firstName", "lastName", "tenant_id")],
                     # user không tự sửa được tenant_id
                 })]}}]},
    }


if __name__ == "__main__":
    text = json.dumps(realm(), indent=2, ensure_ascii=False) + "\n"
    if sys.argv[1:] == ["--write"]:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "realm-sme.json")
        if not os.path.isfile(path) or open(path, encoding="utf-8").read() != text:
            with open(path, "w", encoding="utf-8") as f:  # ghi tại chỗ: file này được gắn vào container Keycloak
                f.write(text)
            print("Đã ghi keycloak/realm-sme.json")
    else:
        sys.stdout.write(text)
