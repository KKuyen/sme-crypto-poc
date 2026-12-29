"""F9: xoay KEK trong Vault transit. KEY_VERSIONING bật: rotate -> rewrap DEK -> rồi mới khóa bản cũ.
Tắt (baseline): rotate và khóa bản cũ ngay, quên rewrap, nên DEK bọc bằng bản cũ không mở được."""
import json
import sys

from common_admin import db
from vault_admin import Admin

KEY = "transit/keys/pii-kek"


def rotate(versioned: bool) -> dict:
    v = Admin()
    v("POST", f"{KEY}/rotate")
    latest = v("GET", KEY)["data"]["latest_version"]
    n = 0
    if versioned:
        with db() as c, c.cursor() as cur:
            cur.execute("SELECT tenant_id, key_version, dek_wrapped FROM tenant_deks")
            for r in cur.fetchall():
                w = v("POST", "transit/rewrap/pii-kek", {"ciphertext": r["dek_wrapped"]})["data"]["ciphertext"]
                cur.execute("UPDATE tenant_deks SET dek_wrapped=%s WHERE tenant_id=%s AND key_version=%s",
                            (w, r["tenant_id"], r["key_version"]))
                n += 1
    v("POST", f"{KEY}/config", {"min_decryption_version": latest})
    return {"kek_version": latest, "rewrapped": n, "min_decryption_version": latest}


def rollback():
    """Cho phép lại các phiên bản cũ (Vault vẫn giữ khóa trong kho lưu trữ)."""
    Admin()("POST", f"{KEY}/config", {"min_decryption_version": 1})


if __name__ == "__main__":
    if sys.argv[1:] == ["rollback"]:
        rollback()
        print("đã mở lại min_decryption_version=1")
    else:
        print(json.dumps(rotate(True)))
