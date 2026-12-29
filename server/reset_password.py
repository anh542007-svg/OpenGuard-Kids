"""Đặt lại mật khẩu phụ huynh khi quên, chạy tại máy đang giữ cơ sở dữ liệu lab."""
import json
import os
from pathlib import Path

from ogk_console import password as read_password
from server.common import now
from server.db import engine, password_hash
from server.privacy import seal


def _dashboard_hint():
    endpoint_file = Path(__file__).resolve().parents[1] / "export" / "ket-noi-lab" / "may-chu.json"
    if endpoint_file.exists():
        try:
            info = json.loads(endpoint_file.read_text(encoding="utf-8"))
            host = str(info.get("host", "")).strip()
            port = int(info.get("port", 8444))
            if host:
                return f"Mở https://{host}:{port} (nếu chạy 2-server-lan.cmd) hoặc https://127.0.0.1:8443 (nếu chạy 1-server.cmd) và đăng nhập bằng mật khẩu mới."
        except (OSError, ValueError, TypeError):
            pass
    return "Mở https://127.0.0.1:8443 (hoặc https://<IP-LAN>:8444 nếu chạy 2-server-lan.cmd) và đăng nhập bằng mật khẩu mới."


def main():
    account = input("Tài khoản phụ huynh (Enter = phuhuynh): ").strip() or "phuhuynh"
    with engine.begin() as db:
        row = db.exec_driver_sql("SELECT id FROM parent WHERE login=?", (account,)).first()
        if row is None:
            raise SystemExit("Không thấy tài khoản này trong cơ sở dữ liệu lab.")
        fresh = read_password(f"Mật khẩu mới cho {account} (ít nhất 10 ký tự): ")
        if len(fresh) < 10:
            raise SystemExit("Mật khẩu phải có ít nhất 10 ký tự. Chưa thay đổi gì.")
        if fresh != read_password("Nhập lại mật khẩu mới: "):
            raise SystemExit("Hai lần nhập không khớp. Chưa thay đổi gì.")
        salt = os.urandom(16).hex()
        db.exec_driver_sql("UPDATE parent SET salt=?,verifier=?,failures=0,locked_until=0 WHERE id=?",
                           (salt, password_hash(fresh, salt), row[0]))
        db.exec_driver_sql("DELETE FROM session WHERE parent_id=?", (row[0],))
        if db.exec_driver_sql("SELECT 1 FROM sqlite_master WHERE type='table' AND name='two_factor'").first():
            db.exec_driver_sql("DELETE FROM two_factor WHERE parent_id=?", (row[0],))
        db.exec_driver_sql(
            "INSERT INTO audit(at,parent_id,child_id,action,ip,old_value,new_value) VALUES(?,?,NULL,'password_reset',?,'Đặt lại cục bộ','Đã đặt mật khẩu mới và tắt 2FA')",
            (now(), row[0], seal("127.0.0.1", "ip")),
        )
    print("Đã đặt lại mật khẩu, mở khóa đăng nhập và tắt mã hai bước của tài khoản này.")
    print(_dashboard_hint())


if __name__ == "__main__":
    main()
