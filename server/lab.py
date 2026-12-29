"""Khởi tạo phòng lab và chạy Uvicorn tại loopback."""
import hashlib
import ipaddress
import ssl
from datetime import datetime, timedelta, timezone
import sys
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from ogk_console import password as read_password
from server.db import DATA, setup


def identity():
    DATA.mkdir(exist_ok=True, parents=True)
    cert_path, key_path = DATA / "localhost.pem", DATA / "tls.key"
    if not cert_path.exists() or not key_path.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OGK localhost")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=90))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                               x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                .sign(key, hashes.SHA256()))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    signing = DATA / "policy.key"
    if not signing.exists():
        signing.write_bytes(ed25519.Ed25519PrivateKey.generate().private_bytes_raw())
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_path.read_text())).hexdigest()
    print("TLS SHA-256:", digest, flush=True)


def main():
    identity()
    try:
        setup()
    except ValueError:
        setup(read_password("Tạo mật khẩu cho phuhuynh (ít nhất 10 ký tự): "))
    print("Dashboard: https://127.0.0.1:8443", flush=True)
    uvicorn.run("server.app:app", host="127.0.0.1", port=8443, proxy_headers=False, loop="asyncio:SelectorEventLoop" if sys.platform=="win32" else "auto",
                ssl_keyfile=str(DATA/"tls.key"), ssl_certfile=str(DATA/"localhost.pem"))


if __name__ == "__main__":
    main()
