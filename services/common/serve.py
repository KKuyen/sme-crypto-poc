"""Chạy một API. MTLS_INTERNAL bật: TLS 1.3, bắt buộc cert client, SAN phải thuộc allow-list."""
import importlib
import os
import ssl
import sys

import uvicorn
from cryptography import x509
from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol

from . import audit
from .flags import on
from .workload import CA, Workload

ALLOWED = set(filter(None, os.environ.get("ALLOWED_CALLERS", "").split(",")))


def sans(der):
    try:
        ext = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return set(ext.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        return set()


class MtlsProtocol(HttpToolsProtocol):
    service = ""

    def connection_made(self, transport):
        super().connection_made(transport)
        obj = transport.get_extra_info("ssl_object")
        der = obj.getpeercert(binary_form=True) if obj else None
        names = sans(der) if der else set()
        if not names & ALLOWED:
            audit.log(self.service, action="mtls.connect", decision="deny", reason="SAN không được phép",
                      peer=",".join(sorted(names)))
            transport.abort()
            return
        inner, peer = self.app, sorted(names & ALLOWED)[0]

        async def app(scope, receive, send):
            await inner({**scope, "client_cert_der": der, "peer": peer}, receive, send)
        self.app = app


def main():
    module, name, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    w = Workload(name)
    w.start()
    app = importlib.import_module(module).create(w)
    kw = {"host": "0.0.0.0", "port": port, "access_log": False, "log_level": "warning"}
    if on("MTLS_INTERNAL"):
        MtlsProtocol.service = name
        kw |= {"http": MtlsProtocol, "ssl_certfile": w.cert, "ssl_keyfile": w.key,
               "ssl_ca_certs": CA, "ssl_cert_reqs": ssl.CERT_REQUIRED}
    cfg = uvicorn.Config(app, **kw)
    cfg.load()
    if cfg.ssl:
        cfg.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
        w.server_ctx = cfg.ssl
    uvicorn.Server(cfg).run()


if __name__ == "__main__":
    main()
