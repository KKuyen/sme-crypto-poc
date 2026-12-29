"""Vault client với quyền người vận hành (root token chỉ nằm trên volume vault-boot)."""
import ssl

import httpx


class Admin:
    def __init__(self):
        self.h = httpx.Client(base_url="https://vault:8200/v1/", timeout=10,
                              verify=ssl.create_default_context(cafile="/pki/ca.pem"),
                              headers={"X-Vault-Token": open("/vault-boot/root-token").read().strip()})

    def __call__(self, method, path, body=None, ok=()):
        r = self.h.request(method, path, json=body)
        if r.status_code in ok:
            return None
        if r.status_code >= 400:
            raise RuntimeError(f"Vault {method} {path}: {r.status_code} {r.text}")
        return r.json() if r.content else {}
