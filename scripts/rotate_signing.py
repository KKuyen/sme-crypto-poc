"""F9: xoay khóa ký ES256 của Keycloak.

Có chồng lấn: (1) công bố khóa mới ở trạng thái passive, (2) chờ Kong/API nạp JWKS, (3) cho khóa mới ký,
khóa cũ vẫn nằm trong JWKS đến khi token cũ hết hạn. Không chồng lấn: thay và xóa khóa cũ ngay.
"""
import sys
import time

from common_admin import Keycloak

TYPE = "org.keycloak.keys.KeyProvider"


def _ec(kc):
    return [c for c in kc("GET", "/components", params={"type": TYPE}) if c["providerId"] == "ecdsa-generated"]


def _prio(c):
    return int(c["config"].get("priority", ["0"])[0])


def rotate(overlap: bool, propagate=8):
    kc = Keycloak()
    old = sorted(_ec(kc), key=_prio)
    cur = old[-1]
    for c in old[:-1]:  # khóa của lần xoay trước nữa: token đã hết hạn từ lâu
        kc("DELETE", f"/components/{c['id']}")
    body = {"name": f"ecdsa-{int(time.time())}", "providerId": "ecdsa-generated", "providerType": TYPE,
            "config": {"priority": [str(_prio(cur) + 1)], "enabled": ["true"],
                       "active": ["false" if overlap else "true"], "ecdsaEllipticCurveKey": ["P-256"]}}
    kc("POST", "/components", json=body)
    if not overlap:
        kc("DELETE", f"/components/{cur['id']}")
        return
    time.sleep(propagate)
    new = max(_ec(kc), key=_prio)
    new["config"]["active"] = ["true"]
    kc("PUT", f"/components/{new['id']}", json=new)
    cur["config"]["active"] = ["false"]
    kc("PUT", f"/components/{cur['id']}", json=cur)


if __name__ == "__main__":
    rotate("--no-overlap" not in sys.argv)
    print("đã xoay khóa ký")
