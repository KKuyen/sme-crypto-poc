"""Danh tính workload: đăng nhập Vault, xin cert ngắn hạn từ Vault PKI, tự gia hạn ở 2/3 thời hạn."""
import logging
import os
import ssl
import threading
import time

import httpx

from .flags import on

CA = os.environ.get("CA_FILE", "/pki/ca.pem")
CREDS = os.environ.get("CREDS_DIR", "/creds")
VAULT = os.environ.get("VAULT_ADDR", "https://vault:8200")
CERTS = os.environ.get("CERT_DIR", "/tmp/certs")
FORCE_TTL = os.path.join(CERTS, "force_ttl")  # tiêm lỗi A12: ép cấp cert sống rất ngắn
log = logging.getLogger("workload")


class VaultDenied(Exception):
    pass


class VaultDown(Exception):
    pass


class Vault:
    def __init__(self):
        self.http = httpx.Client(base_url=VAULT, verify=ssl.create_default_context(cafile=CA), timeout=3)
        self._token, self._exp = None, 0.0

    def token(self):
        # Baseline: mọi dịch vụ dùng chung root token (cấu hình sai thật, vault/init.py đặt vào đây).
        root = os.path.join(CREDS, "root-token")
        if os.path.exists(root):
            return open(root).read().strip()
        if time.time() > self._exp:
            r = self._send("POST", "auth/approle/login", None, {
                "role_id": open(f"{CREDS}/role_id").read().strip(),
                "secret_id": open(f"{CREDS}/secret_id").read().strip()})
            self._token = r["auth"]["client_token"]
            self._exp = time.time() + r["auth"]["lease_duration"] * 2 / 3
        return self._token

    def _send(self, method, path, token, body=None):
        try:
            r = self.http.request(method, f"/v1/{path}", json=body,
                                  headers={"X-Vault-Token": token} if token else {})
        except httpx.TransportError as e:
            raise VaultDown(str(e)) from e
        if r.status_code in (400, 403):
            raise VaultDenied(f"{r.status_code} {r.json().get('errors')}")
        if r.status_code >= 500:
            raise VaultDown(f"Vault trả {r.status_code}")
        r.raise_for_status()
        return r.json() if r.content else {}

    def call(self, method, path, body=None):
        return self._send(method, path, self.token(), body)


class Workload:
    def __init__(self, name):
        self.name, self.vault = name, Vault()
        os.makedirs(CERTS, mode=0o700, exist_ok=True)
        self.cert, self.key = f"{CERTS}/tls.pem", f"{CERTS}/tls.key"
        self.server_ctx = None  # uvicorn đặt vào; gia hạn thì nạp lại ngay trên context đang chạy
        self._client, self.not_after, self._renew_at = None, 0.0, 0.0

    def issue(self, ttl=None, role=None):
        d = self.vault.call("POST", f"pki/issue/{role or self.name}",
                            {"common_name": role or self.name, "ttl": ttl or os.environ.get("CERT_TTL", "24h")})
        return d["data"]

    def renew(self):
        forced = open(FORCE_TTL).read().strip() if os.path.exists(FORCE_TTL) else None
        d = self.issue(forced)
        for path, text in ((self.key, d["private_key"]), (self.cert, "\n".join([d["certificate"], *d["ca_chain"]]))):
            with open(os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                f.write(text + "\n")
            os.replace(path + ".new", path)
        ctx = ssl.create_default_context(cafile=CA)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.cert, self.key)
        if self.server_ctx:
            self.server_ctx.load_cert_chain(self.cert, self.key)
        self._client = httpx.Client(verify=ctx, timeout=5, limits=httpx.Limits(max_keepalive_connections=50))
        self.not_after = d["expiration"]
        self._renew_at = time.time() + (self.not_after - time.time()) * 2 / 3
        self._forced = forced

    def client(self) -> httpx.Client:
        """Lấy một lần cho mỗi request: token gắn cert và kết nối mTLS phải dùng cùng một cert."""
        return self._client

    def start(self):
        for _ in range(60):
            try:
                self.renew()
                break
            except VaultDown:
                time.sleep(1)
        else:
            raise SystemExit("Không xin được cert từ Vault")
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            time.sleep(1)
            forced = os.path.exists(FORCE_TTL)
            changed = forced != bool(self._forced)
            due = on("CERT_AUTO_RENEW") and time.time() > self._renew_at
            if changed or due:
                try:
                    self.renew()
                except Exception as e:  # Vault hỏng: thử lại vòng sau, cert cũ vẫn dùng đến khi hết hạn
                    log.warning("gia hạn cert lỗi: %s", e)
