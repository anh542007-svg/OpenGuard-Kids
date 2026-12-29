"""Optional phone dashboard on the private lab LAN, using the same database as the local server."""
import argparse
import ipaddress
import json
from pathlib import Path
from datetime import datetime,timedelta,timezone
import sys
import uvicorn
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from server.db import DATA


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("ipv4")
    ip=ipaddress.IPv4Address(parser.parse_args().ipv4)
    if not ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        raise SystemExit("Dùng IPv4 của card mạng LAN lab.")
    if not (DATA/"server.sqlite3").exists():
        raise SystemExit("Khởi động 1-server.cmd trước")
    crt,key=DATA/f"lan-{ip}.pem",DATA/f"lan-{ip}.key"
    if not crt.exists() or not key.exists():
        priv=ec.generate_private_key(ec.SECP256R1())
        cn=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,str(ip))])
        now=datetime.now(timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(cn).issuer_name(cn).public_key(priv.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
              .not_valid_after(now+timedelta(days=90)).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip)]),False)
              .sign(priv,hashes.SHA256()))
        crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key.write_bytes(priv.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    # Only the public TLS certificate and endpoint leave the server.
    base=Path(sys.executable).resolve().parent if getattr(sys,"frozen",False) else Path(__file__).resolve().parents[1]
    share=base/"export"/"ket-noi-lab"
    share.mkdir(exist_ok=True,parents=True)
    (share/"may-chu.pem").write_bytes(crt.read_bytes())
    (share/"may-chu.json").write_text(json.dumps({"host":str(ip),"port":8444}),encoding="utf-8")
    print("Để ghép máy Windows thứ hai, chép riêng thư mục này sang cạnh 3-agent.cmd:",share,flush=True)
    print("Dashboard:",f"https://{ip}:8444","SHA-256:",x509.load_pem_x509_certificate(crt.read_bytes()).fingerprint(hashes.SHA256()).hex(),flush=True)
    uvicorn.run("server.app:app",host=str(ip),port=8444,proxy_headers=False, loop="asyncio:SelectorEventLoop" if sys.platform=="win32" else "auto",ssl_certfile=str(crt),ssl_keyfile=str(key))


if __name__=="__main__":
    main()
