"""Máy khách thử nghiệm một lượt. Token chỉ tồn tại trong bộ nhớ."""
import base64
import hashlib
import http.client
import json
import os
import secrets
import ssl
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def app_root():
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        for candidate in (exe_dir, exe_dir.parent):
            if (candidate / "ket-noi-lab").exists() or (candidate / "13-loc-web.cmd").exists():
                return candidate
        return exe_dir
    return Path(__file__).resolve().parents[1]


ROOT = app_root()


class LabClient:
    def __init__(self, cert, port=8443, host="127.0.0.1"):
        self.port = port
        self.host = host
        self.base_url = f"https://{host}:{port}"
        self.context = ssl.create_default_context(cafile=str(cert))
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).digest()

    def request(self, path, body=None, token=None):
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=10)
        try:
            conn.connect()
            if hashlib.sha256(conn.sock.getpeercert(binary_form=True)).digest() != self.pin:
                raise ssl.SSLError("Sai dấu vân tay chứng chỉ")
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = "Bearer " + token
            conn.request("GET" if body is None else "POST", path,
                         None if body is None else json.dumps(body), headers)
            response = conn.getresponse()
            result = json.loads(response.read())
            if response.status >= 400:
                raise ValueError(f"HTTP {response.status}: {result.get('detail')}")
            return result
        finally:
            conn.close()


def verify(envelope, identity):
    payload = envelope["payload"]
    key = Ed25519PublicKey.from_public_bytes(base64.b64decode(identity["public_key"]))
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    key.verify(base64.b64decode(envelope["signature"]), data)
    if payload["device_id"] != identity["device_id"]:
        raise ValueError("Chính sách dành cho thiết bị khác")
    return payload


def main(port=8443):
    directory = Path(os.environ.get("OGK_DATA", ROOT / ".lab"))
    client = LabClient(directory/"localhost.pem", port)
    install_id = directory/"probe.id"
    if not install_id.exists():
        install_id.write_text(secrets.token_hex(32), encoding="ascii")
    fingerprint = hashlib.sha256(install_id.read_bytes()).hexdigest()
    code = input("Nhập mã ghép 8 ký tự: ").strip().upper()
    identity = client.request("/enroll", {"code": code, "fingerprint": fingerprint})
    policy = verify(client.request("/policy", token=identity["access_token"]), identity)
    beat = client.request("/heartbeat", {"status": "online", "used_sec": 0, "policy_version": policy["version"]},
                          identity["access_token"])
    if beat["policy_version"] != policy["version"]:
        raise ValueError("Phiên bản heartbeat khác chính sách vừa nhận")
    rules = policy["rules"]
    print(f"OK | device={identity['device_id'][:8]} | policy_version={policy['version']} | heartbeat=OK")
    print(f"Hạn mức: ngày thường {rules['weekday_minutes']} phút, cuối tuần {rules['weekend_minutes']} phút.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Kiểm tra thất bại: {exc}")
