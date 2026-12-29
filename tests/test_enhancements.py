"""Tests for the 6 pre-packaging enhancements: DNS firewall, SafeSearch/DoH, PDF print, Service tray UI, password change, and manual seed."""
import base64
from contextlib import closing
import http.cookiejar
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import urllib.error
import urllib.parse
import urllib.request

from dnslib import DNSRecord, QTYPE, RCODE
from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL

from agent.catalog import Catalog
from agent.dns import answer
from agent import http_proxy
import server.common as server_common
import server.db as server_db
from server.privacy import cipher
import server.seed as server_seed
import test_step2

ROOT = Path(__file__).resolve().parents[1]


class EnhancementUnitTests(unittest.TestCase):
    def test_expanded_safesearch_and_doh_endpoints(self):
        cat = Catalog()
        self.assertEqual(cat.decide("www.bing.com", {}), "safesearch")
        self.assertEqual(cat.decide("bing.com", {}), "safesearch")
        self.assertEqual(cat.decide("duckduckgo.com", {}), "safesearch")
        self.assertEqual(cat.decide("www.duckduckgo.com", {}), "safesearch")
        for doh in ("dns.adguard-dns.com", "doh.cleanbrowsing.org", "dns.alidns.com", "dns.sb", "doh.dns.sb"):
            self.assertEqual(cat.decide(doh, {}), "block")

        bing_q = DNSRecord.question("www.bing.com", "A")
        bing_r = DNSRecord.parse(answer(bing_q.pack(), lambda n: cat.decide(n, {}), "127.0.0.1"))
        self.assertEqual(bing_r.header.rcode, RCODE.NOERROR)
        self.assertEqual(str(bing_r.rr[0].rdata), "204.79.197.220")

        ddg_q = DNSRecord.question("www.duckduckgo.com", "A")
        ddg_r = DNSRecord.parse(answer(ddg_q.pack(), lambda n: cat.decide(n, {}), "127.0.0.1"))
        self.assertEqual(ddg_r.header.rcode, RCODE.NOERROR)
        self.assertEqual(ddg_r.rr[0].rtype, QTYPE.CNAME)
        self.assertEqual(str(ddg_r.rr[0].rdata), "safe.duckduckgo.com.")

        with patch("agent.http_proxy.socket.getaddrinfo", side_effect=OSError("stop")) as mock_gai:
            with self.assertRaises(OSError):
                http_proxy.dial_public("www.bing.com", 443, "safesearch")
            self.assertEqual(mock_gai.call_args.args[0], "204.79.197.220")
            with self.assertRaises(OSError):
                http_proxy.dial_public("www.duckduckgo.com", 443, "safesearch")
            self.assertEqual(mock_gai.call_args.args[0], "safe.duckduckgo.com")

    def test_web_session_firewall_and_syntax(self):
        src = (ROOT / "lab" / "web-session.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("Enable-DnsFirewall", src)
        self.assertIn("OGK Block DoT 853", src)
        self.assertIn("O:LSD:(A;;CC;;;IU)", src)
        self.assertIn("Get-NetFirewallRule -Group $tag", src)
        self.assertIn("-ExecutionPolicy Bypass", src)
        if sys.platform == "win32":
            p = str(ROOT / "lab" / "web-session.ps1")
            cmd = f"$e=$null; $null=[System.Management.Automation.Language.Parser]::ParseFile('{p}',[ref]$null,[ref]$e); if($e.Count){{throw ($e|Out-String)}}"
            res = subprocess.run(["powershell.exe", "-NoProfile", "-Command", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)

    def test_service_mode_hides_stop_demo_button_on_rest_screen(self):
        from agent import tray
        from agent.runtime import HOME

        for directory, expect_stop_btn in ((HOME, False), (Path("demo-mode"), True)):
            ui = object.__new__(tray.Tray)
            ui.root = MagicMock()
            ui.screen = None
            ui.directory = directory
            ui.request_time = MagicMock()
            with patch.object(tray, "tk") as m_tk, \
                 patch.object(tray, "ttk") as m_ttk, \
                 patch.object(tray.ctypes, "windll", create=True):
                m_tk.Toplevel.return_value.winfo_screenwidth.return_value = 1280
                ui.rest("Hết giờ.")
                labels = [call.kwargs.get("text", "") for call in m_ttk.Button.call_args_list]
                self.assertEqual("Dừng buổi thử trên máy này" in labels, expect_stop_btn)

    def test_manual_seed_script_populates_reports_idempotently(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            key = base64.b64encode(os.urandom(32)).decode()
            eng = create_engine(
                URL.create("sqlite", database=str(data / "server.sqlite3")),
                connect_args={"timeout": 15, "check_same_thread": False},
            )
            event.listen(eng, "connect", server_db.configure)
            cipher.cache_clear()
            try:
                with patch.dict(os.environ, {"OGK_DATA": tmp, "OGK_DATA_KEY": key}), \
                     patch.object(server_db, "engine", eng), \
                     patch.object(server_db, "DATA", data):
                    server_db.setup("SeedParentPass123!")
                    res = server_seed.seed_demo_data(days=7)
                    self.assertGreater(res["inserted_events"], 50)
                    # Refuses re-seeding without --force
                    with self.assertRaises(RuntimeError):
                        server_seed.seed_demo_data(days=7)
                    # Idempotent with --force (event_receipt prevents duplicates)
                    res2 = server_seed.seed_demo_data(days=7, force=True)
                    self.assertEqual(res2["inserted_events"], 0)
                    with eng.connect() as db:
                        from server.analytics import report
                        rep = report(db, 1, "week", stamp=server_common.now())
                        self.assertGreater(rep["total"], 0)
                        self.assertGreater(rep["blocks"], 0)
                        self.assertTrue(rep["apps"])
                        self.assertTrue(rep["domains"])
            finally:
                cipher.cache_clear()
                eng.dispose()


class EnhancementIntegrationTests(unittest.TestCase):
    setUp = test_step2.LabFlow.setUp
    stop = staticmethod(test_step2.LabFlow.stop)
    web = test_step2.LabFlow.web
    value = test_step2.LabFlow.value
    login = test_step2.LabFlow.login
    pair = test_step2.LabFlow.pair
    family = test_step2.LabFlow.family

    def test_report_has_pdf_print_button_and_css(self):
        self.login()
        html = self.web("/reports/1")
        self.assertIn("In / Lưu PDF", html)
        self.assertIn("window.print()", html)
        self.assertIn("@media print", html)

    def test_change_password_invalidates_other_sessions_and_logs_audit(self):
        old_pw = self.env["OGK_TEST_PASSWORD"]
        new_pw = "NewParentPass-2026!"
        panel = self.login()
        csrf = self.value(panel, "csrf")

        # Open a second browser session for the same parent
        other_browser = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            urllib.request.HTTPSHandler(context=self.client.context),
        )
        with other_browser.open(self.url + "/", timeout=5) as r:
            home2 = r.read().decode()
        with other_browser.open(
            self.url + "/auth/login",
            data=urllib.parse.urlencode({"csrf": self.value(home2, "csrf"), "login": "phuhuynh", "password": old_pw}).encode(),
            timeout=5,
        ) as r:
            r.read()

        # Validation failures: wrong current password, too short, mismatch, bad CSRF
        for fields, expected in (
            ({"csrf": "bad", "current_password": old_pw, "new_password": new_pw, "confirm_password": new_pw}, 403),
            ({"csrf": csrf, "current_password": "wrong-pass", "new_password": new_pw, "confirm_password": new_pw}, 403),
            ({"csrf": csrf, "current_password": old_pw, "new_password": "short", "confirm_password": "short"}, 422),
            ({"csrf": csrf, "current_password": old_pw, "new_password": new_pw, "confirm_password": "other-123456"}, 422),
            ({"csrf": csrf, "current_password": old_pw, "new_password": old_pw, "confirm_password": old_pw}, 422),
        ):
            with self.assertRaises(urllib.error.HTTPError) as err:
                self.web("/tai-khoan/password", **fields)
            self.assertEqual(err.exception.code, expected)

        # Valid password change succeeds, keeps current session, invalidates other session
        page = self.web(
            "/tai-khoan/password",
            csrf=csrf,
            current_password=old_pw,
            new_password=new_pw,
            confirm_password=new_pw,
        )
        self.assertIn("Đã đổi mật khẩu thành công", page)
        self.assertIn("Đổi mật khẩu", page)

        # Other session is logged out (trying /tai-khoan returns 403)
        with self.assertRaises(urllib.error.HTTPError) as err:
            other_browser.open(self.url + "/tai-khoan", timeout=5)
        self.assertEqual(err.exception.code, 403)

        # Verify audit row exists and leaks no plaintext password
        with closing(sqlite3.connect(self.data / "server.sqlite3")) as db:
            row = db.execute(
                "SELECT child_id, old_value, new_value FROM audit WHERE action='password_changed'"
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertIsNone(row[0])
        self.assertNotIn(old_pw, str(row))
        self.assertNotIn(new_pw, str(row))

        # Logout and verify login works ONLY with new password
        self.web("/auth/logout", csrf=csrf)
        login_csrf = self.value(self.web("/"), "csrf")
        with self.assertRaises(urllib.error.HTTPError) as err:
            self.web("/auth/login", csrf=login_csrf, login="phuhuynh", password=old_pw)
        self.assertEqual(err.exception.code, 401)
        logged_in = self.web("/auth/login", csrf=login_csrf, login="phuhuynh", password=new_pw)
        self.assertIn("Thiết bị của gia đình", logged_in)


if __name__ == "__main__":
    unittest.main(verbosity=2)