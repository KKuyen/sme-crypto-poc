"""Chạy một lần: sinh Root CA lab và cert TLS ban đầu cho Vault, PostgreSQL.

CA được nhập vào Vault PKI (vault/init.py) rồi xóa khóa CA khỏi volume; từ đó Vault là CA nội bộ duy nhất.
"""
import datetime as dt
import os
import shutil

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU
from cryptography.x509.oid import NameOID


def pem_key(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


def put(path, data, uid, mode):
    with open(path, "wb") as f:
        f.write(data)
    os.chown(path, uid, uid)
    os.chmod(path, mode)


def build(cn, issuer_cn, pub, signer, signer_pub, ca, days):
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_pub), False)
         .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True))
    if not ca:
        b = (b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn), x509.DNSName("localhost")]), False)
             .add_extension(x509.ExtendedKeyUsage([EKU.SERVER_AUTH]), False))
    return b.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


os.makedirs("/logs", exist_ok=True)
os.chmod("/logs", 0o1777)
for d, u in (("/vault-data", 100), ("/vault-boot", 100), ("/kong", 10001), ("/tls/kong", 10001),
             ("/tls/keycloak", 10001), ("/tls/opa", 10001)):
    os.chown(d, u, u)
if os.path.exists("/pki/ca.pem"):
    print("bootstrap: đã có CA, bỏ qua")
else:
    ca = ec.generate_private_key(ec.SECP256R1())
    ca_pem = build("SME Lab Root CA", "SME Lab Root CA", ca.public_key(), ca, ca.public_key(), True, 3650)
    for name, d, uid in (("vault", "/tls/vault", 100), ("postgres", "/tls/postgres", 70)):
        k = ec.generate_private_key(ec.SECP256R1())
        os.chown(d, uid, uid)
        put(f"{d}/tls.key", pem_key(k), uid, 0o600)
        put(f"{d}/tls.pem", build(name, "SME Lab Root CA", k.public_key(), ca, ca.public_key(), False, 825), uid, 0o644)
    put("/ca-import/bundle.pem", pem_key(ca) + ca_pem, 0, 0o600)
    put("/pki/ca.pem", ca_pem, 0, 0o644)
    print("bootstrap: đã sinh CA và cert ban đầu")
