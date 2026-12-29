"""Provision a maintenance-only account from the machine hosting the lab."""
import os
from ogk_console import password as read_password
from server.db import engine,password_hash


def main():
    login=input("Tài khoản quản trị mới: ").strip()
    pw=read_password("Mật khẩu mới (tối thiểu 10 ký tự): ")
    if not login or len(pw)<10:
        raise SystemExit("Tên hoặc mật khẩu không hợp lệ")
    salt=os.urandom(16).hex()
    with engine.begin() as db:
        db.exec_driver_sql("INSERT INTO parent(login,salt,verifier,role) VALUES(?,?,?,'admin')",
                           (login,salt,password_hash(pw,salt)))
    print("Đã tạo tài khoản bảo trì.")


if __name__=="__main__":
    main()
