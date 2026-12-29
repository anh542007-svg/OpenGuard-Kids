import argparse
import ipaddress
import hashlib
import json
import socket
import ssl
import os
from pathlib import Path
import subprocess
import sys
import threading
from agent.probe import ROOT
from agent.runtime import HOME, Runtime, initialize


def resolver():
    from agent.upstream import select
    return select() or input("Nhập địa chỉ DNS của mạng đang dùng: ").strip()


def enrollment_server():
    profile = ROOT/"ket-noi-lab"
    if not profile.exists():
        cwd_profile = Path.cwd()/"ket-noi-lab"
        if cwd_profile.exists():
            profile = cwd_profile
    if not profile.exists():
        return Path(os.environ.get("OGK_DATA",ROOT/".lab"))/"localhost.pem", "127.0.0.1", 8443
    config = json.loads((profile/"may-chu.json").read_text(encoding="utf-8"))
    host = ipaddress.IPv4Address(config["host"])
    port = config["port"]
    if not host.is_private or host.is_loopback or host.is_multicast or host.is_unspecified or port != 8444:
        raise ValueError("Kiểm tra lại cấu hình máy chủ lab trong ket-noi-lab.")
    cert = profile/"may-chu.pem"
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    print(f"Máy chủ LAN https://{host}:{port} • SHA-256: {pin}")
    print("Đối chiếu dấu vân tay với cửa sổ server trước khi nhập mã ghép.")
    return cert, str(host), port


def check_server_reachable(host, port, timeout=4.0):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return
    except OSError as exc:
        raise ValueError(
            f"Không kết nối được máy chủ tại {host}:{port} ({exc}). "
            "Hãy bật 2-server-lan.cmd (hoặc 1-server.cmd) trên máy phụ huynh trước."
        ) from exc


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["demo","core","setup-service","tray"])
    args=parser.parse_args()
    directory=HOME if args.mode in ("setup-service","tray") else Path(os.environ["LOCALAPPDATA"])/"OGK-Step3"
    if args.mode in ("demo","setup-service","core"):
        from agent.erase import finish
        finish(directory)
    if args.mode in ("demo","setup-service") and not (directory/"identity.bin").exists():
        try:
            cert, host, port = enrollment_server()
            check_server_reachable(host, port)
            initialize(directory,input("Nhập mã ghép mới (8 ký tự): "),cert,resolver(),host,port)
        except ValueError as exc:
            print(f"Lỗi ghép thiết bị: {exc}", file=sys.stderr)
            raise SystemExit(1) from None
    if args.mode=="core":
        Runtime(directory,threading.Event(),1053).run()
    elif args.mode in ("demo","tray"):
        from agent.tray import main as tray
        core_cmd=[sys.executable,"core"] if getattr(sys,"frozen",False) else [sys.executable,"-m","agent.lab3","core"]
        proc=subprocess.Popen(core_cmd) if args.mode=="demo" else None
        try:
            tray(directory)
        finally:
            if proc:
                try:
                    proc.wait(timeout=35)
                except subprocess.TimeoutExpired:
                    proc.terminate()


if __name__=="__main__":
    main()
