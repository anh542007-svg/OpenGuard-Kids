"""Comprehensive F4.4 & NT5 audit completeness, old/new diffs, and parent/child scope isolation tests."""
import base64
from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.parse
import urllib.request

from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL

import server.db as server_db
from server.mfa import totp
from server.privacy import cipher, reveal
import server.reset_password as reset_pw
import test_step2


class ResetPasswordAuditUnitTests(unittest.TestCase):
    def test_reset_password_writes_account_audit_with_encrypted_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            key = base64.b64encode(os.urandom(32)).decode()
            engine = create_engine(
                URL.create("sqlite", database=str(data / "server.sqlite3")),
                connect_args={"timeout": 15, "check_same_thread": False},
            )
            event.listen(engine, "connect", server_db.configure)

            cipher.cache_clear()
            try:
                with patch.dict(os.environ, {"OGK_DATA": tmp, "OGK_DATA_KEY": key}), \
                     patch.object(server_db, "engine", engine), \
                     patch.object(server_db, "DATA", data), \
                     patch.object(reset_pw, "engine", engine), \
                     patch("builtins.input", return_value="phuhuynh"), \
                     patch.object(reset_pw, "read_password", side_effect=["NewSecurePass123!", "NewSecurePass123!"]):
                    server_db.setup("InitialPass123!")
                    reset_pw.main()

                    with engine.connect() as db:
                        rows = db.exec_driver_sql(
                            "SELECT parent_id, child_id, action, ip, old_value, new_value FROM audit WHERE action='password_reset'"
                        ).fetchall()
                        self.assertEqual(len(rows), 1)
                        pid, cid, act, ip_blob, old_v, new_v = rows[0]
                        self.assertEqual((pid, cid, act), (1, None, "password_reset"))
                        self.assertTrue(ip_blob.startswith("gcm."))
                        self.assertEqual(reveal(ip_blob, "ip"), "127.0.0.1")
                        self.assertEqual(old_v, "Đặt lại cục bộ")
                        self.assertIn("mật khẩu mới", new_v)
            finally:
                cipher.cache_clear()
                engine.dispose()


class F44NT5AuditAndPermissionTests(unittest.TestCase):
    setUp = test_step2.LabFlow.setUp
    stop = staticmethod(test_step2.LabFlow.stop)
    web = test_step2.LabFlow.web
    value = test_step2.LabFlow.value
    login = test_step2.LabFlow.login
    pair = test_step2.LabFlow.pair
    family = test_step2.LabFlow.family

    def test_security_audit_logs_and_child_ip_and_scope_isolation(self):
        csrf, dev, kid, _ = self.family()
        pw = self.env["OGK_TEST_PASSWORD"]

        # Verify consent_pair & device_enrolled audit rows now include before/after values
        with closing(sqlite3.connect(self.data / "server.sqlite3")) as db:
            pair_row = db.execute(
                "SELECT old_value, new_value, ip FROM audit WHERE action='consent_pair'"
            ).fetchone()
            enroll_row = db.execute(
                "SELECT old_value, new_value, ip FROM audit WHERE action='device_enrolled'"
            ).fetchone()
        self.assertEqual(pair_row[:2], ("Mã ghép còn hiệu lực: 0", "Đồng ý ghép · 1 mã mới dùng một lần trong 10 phút"))
        self.assertTrue(pair_row[2].startswith("gcm."))
        self.assertEqual(enroll_row[:2], ("Chưa ghép thiết bị", f"Đã ghép máy {dev['device_id'][:8]} · mã đã sử dụng"))
        self.assertTrue(enroll_row[2].startswith("gcm."))

        # 1. TOTP setup, confirm, disable write audit logs without exposing secrets/recovery codes
        setup_html = self.web("/tai-khoan/totp/setup", csrf=csrf, password=pw)
        secret = re.search(r">([A-Z2-7]{32})</code>", setup_html)[1]
        confirm_html = self.web("/tai-khoan/totp/confirm", csrf=csrf, code=totp(secret, int(time.time()) // 30))
        codes = re.findall(r"<code>([A-F0-9]{4}(?:-[A-F0-9]{4}){3})</code>", confirm_html)
        self.assertEqual(len(codes), 6)
        self.web("/tai-khoan/totp/disable", csrf=csrf, password=pw, code=codes[0])

        account_page = self.web("/tai-khoan")
        for expected in (
            "Nhật ký quản trị tài khoản",
            "Thiết lập TOTP",
            "Bật TOTP",
            "Tắt TOTP",
            "IP: 127.0.0.1",
        ):
            self.assertIn(expected, account_page)

        with closing(sqlite3.connect(self.data / "server.sqlite3")) as db:
            sec_rows = db.execute(
                "SELECT action, child_id, ip, old_value, new_value FROM audit WHERE child_id IS NULL ORDER BY id"
            ).fetchall()
            self.assertEqual([r[0] for r in sec_rows], ["totp_setup", "totp_enabled", "totp_disabled"])
            for act, cid, ip_blob, old_v, new_v in sec_rows:
                self.assertIsNone(cid)
                self.assertTrue(ip_blob.startswith("gcm."))
                self.assertNotIn(secret, f"{old_v} {new_v}")
                for c in codes:
                    self.assertNotIn(c, f"{old_v} {new_v}")

        # 2. Child report shows full child-scoped audit (including IP), never account-level security events.
        child_html = kid("/child/report")
        self.assertIn("Đồng ý ghép máy", child_html)
        self.assertIn("Đã ghép máy", child_html)
        self.assertIn("IP: 127.0.0.1", child_html)
        for forbidden in ("xác thực hai bước", "totp", "Đặt lại mật khẩu"):
            self.assertNotIn(forbidden, child_html)

        # Parent report shows IP but NOT account-level totp_* events
        parent_report = self.web("/reports/1")
        self.assertIn("IP: 127.0.0.1", parent_report)
        self.assertNotIn("Thiết lập xác thực hai bước", parent_report)

        # 3. Child session is rejected from /tai-khoan & /tai-khoan/totp/*
        for route, body in (
            ("/tai-khoan", None),
            ("/tai-khoan/totp/setup", {"csrf": "x", "password": pw}),
            ("/tai-khoan/totp/confirm", {"csrf": "x", "code": "123456"}),
            ("/tai-khoan/totp/disable", {"csrf": "x", "password": pw, "code": "123456"}),
        ):
            with self.assertRaises(urllib.error.HTTPError) as err:
                kid(route, **body) if body else kid(route)
            self.assertIn(err.exception.code, (401, 403))

        # 4. Second parent account cannot see Parent 1's security audit logs on /tai-khoan,
        #    and 5 failed logins trigger a login_locked audit entry
        with closing(sqlite3.connect(self.data / "server.sqlite3")) as db, db:
            db.execute(
                "INSERT INTO parent(id,login,salt,verifier,role) VALUES(2,'otherparent','00',?,'parent')",
                (server_db.password_hash("OtherParentPass123!", "00"),),
            )
            db.execute(
                "INSERT INTO parent(id,login,salt,verifier,role) VALUES(3,'maint','00',?,'admin')",
                (server_db.password_hash("MaintAdminPass123!", "00"),),
            )
        # Admin blocked on /tai-khoan (403)
        admin_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(),
            urllib.request.HTTPSHandler(context=self.client.context),
        )
        home_a = admin_opener.open(self.url + "/", timeout=5).read().decode()
        admin_opener.open(
            self.url + "/auth/login",
            data=urllib.parse.urlencode({"csrf": self.value(home_a, "csrf"), "login": "maint", "password": "MaintAdminPass123!"}).encode(),
            timeout=5,
        )
        with self.assertRaises(urllib.error.HTTPError) as a_err:
            admin_opener.open(self.url + "/tai-khoan", timeout=5)
        self.assertEqual(a_err.exception.code, 403)

        # Parent 2 logs in -> sees empty security log, NOT Parent 1's TOTP rows
        p2_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(),
            urllib.request.HTTPSHandler(context=self.client.context),
        )
        home_p2 = p2_opener.open(self.url + "/", timeout=5).read().decode()
        p2_opener.open(
            self.url + "/auth/login",
            data=urllib.parse.urlencode({"csrf": self.value(home_p2, "csrf"), "login": "otherparent", "password": "OtherParentPass123!"}).encode(),
            timeout=5,
        )
        p2_sec = p2_opener.open(self.url + "/tai-khoan", timeout=5).read().decode()
        self.assertIn("Chưa có thay đổi.", p2_sec)
        self.assertNotIn("Tắt xác thực hai bước", p2_sec)

        # 5 wrong passwords on otherparent -> login_locked audit row
        bad_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(),
            urllib.request.HTTPSHandler(context=self.client.context),
        )
        home_bad = bad_opener.open(self.url + "/", timeout=5).read().decode()
        bad_csrf = self.value(home_bad, "csrf")
        for _ in range(5):
            with self.assertRaises(urllib.error.HTTPError):
                bad_opener.open(
                    self.url + "/auth/login",
                    data=urllib.parse.urlencode({"csrf": bad_csrf, "login": "otherparent", "password": "wrong"}).encode(),
                    timeout=5,
                )

        # 5. Profile erase logs sanitized profile_erased (child_id IS NULL, NO alias leaked)
        self.web("/reports/1/erase", csrf=csrf, confirm="Bé Demo")
        with closing(sqlite3.connect(self.data / "server.sqlite3")) as db:
            locked = db.execute("SELECT old_value, new_value FROM audit WHERE parent_id=2 AND action='login_locked'").fetchone()
            erased = db.execute("SELECT child_id, old_value, new_value FROM audit WHERE parent_id=1 AND action='child_erased'").fetchone()
        self.assertEqual(locked, ("Đang mở", "Tạm khóa 15 phút do nhập sai 5 lần"))
        self.assertIsNone(erased[0])
        self.assertEqual(erased[1:], ("Có hồ sơ", "Đã xóa hồ sơ trên máy chủ; máy ngoại tuyến xóa khi kết nối lại"))
        self.assertNotIn("Bé Demo", f"{erased[1]} {erased[2]}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
