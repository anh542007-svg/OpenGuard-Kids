"""Tests for standalone child-PC packaging, frozen path lookup, preflight check, and PS scripts."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from agent import client_cli, lab3, maintenance, probe
from server.db import ROOT


class PortableSetupTests(unittest.TestCase):
    def test_app_root_source_and_frozen_layouts(self):
        self.assertEqual(probe.app_root(), ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp)
            (pkg / "bin").mkdir()
            (pkg / "ket-noi-lab").mkdir()
            exe_in_bin = pkg / "bin" / "OGKAgent.exe"
            exe_in_bin.write_bytes(b"")
            with patch.object(sys, "frozen", True, create=True), patch.object(sys, "executable", str(exe_in_bin)):
                self.assertEqual(probe.app_root(), pkg.resolve())

            exe_flat = pkg / "OGKAgent.exe"
            exe_flat.write_bytes(b"")
            with patch.object(sys, "frozen", True, create=True), patch.object(sys, "executable", str(exe_flat)):
                self.assertEqual(probe.app_root(), pkg.resolve())

    def test_check_server_reachable(self):
        class DummyConn:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        with patch("agent.lab3.socket.create_connection", return_value=DummyConn()) as m_conn:
            lab3.check_server_reachable("192.168.56.1", 8444, timeout=1.0)
            m_conn.assert_called_once_with(("192.168.56.1", 8444), timeout=1.0)
        with patch("agent.lab3.socket.create_connection", side_effect=OSError("timed out")):
            with self.assertRaisesRegex(ValueError, "Không kết nối được máy chủ"):
                lab3.check_server_reachable("192.168.56.1", 8444, timeout=0.5)

    def test_maintenance_running_handles_timeout_and_refused(self):
        for err in (TimeoutError("timed out"), ConnectionRefusedError("refused")):
            with patch("agent.maintenance.socket.create_connection", side_effect=err):
                self.assertFalse(maintenance.running())

    def test_client_cli_dispatch(self):
        with patch("agent.lab3.main") as m_lab:
            client_cli.main(["tray"])
            m_lab.assert_called_once()
        with patch("agent.maintenance.main") as m_maint:
            client_cli.main(["uninstall", "--service"])
            m_maint.assert_called_once()
        with self.assertRaises(SystemExit) as ctx:
            client_cli.main(["unknown-cmd"])
        self.assertEqual(ctx.exception.code, 2)

    def test_web_session_script_hash_unchanged(self):
        raw = (ROOT / "lab" / "web-session.ps1").read_bytes()
        norm = raw.removeprefix(b"\xef\xbb\xbf").replace(b"\r\n", b"\n").rstrip(b"\n")
        digest = hashlib.sha256(norm).hexdigest()
        self.assertEqual(digest, "8bb17fbfe3470df1bd7cd02bd7f058327b7bad9620fd051d6c84a33143f838e6")

    @unittest.skipUnless(sys.platform == "win32", "PowerShell AST syntax check")
    def test_powershell_scripts_parse_cleanly(self):
        scripts = [
            str(ROOT / "install-service.ps1"),
            str(ROOT / "update-service.ps1"),
            str(ROOT / "uninstall-service.ps1"),
        ]
        cmd = (
            "$errors = $null; "
            "foreach ($f in @(" + ",".join(f"'{s}'" for s in scripts) + ")) { "
            "$null = [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$errors); "
            "if ($errors.Count -gt 0) { throw ($f + ': ' + ($errors | Out-String)) } "
            "}"
        )
        res = subprocess.run(["powershell.exe", "-NoProfile", "-Command", cmd], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)

    def test_tray_main_handles_missing_token_without_crash(self):
        from agent import tray

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            notices = []
            with patch.object(sys, "frozen", True, create=True), \
                 patch.object(tray, "_show_user_error", lambda t, m: notices.append((t, m)) or True):
                tray.main(tmp_dir)
            self.assertEqual(len(notices), 1)
            self.assertIn("tray.token", notices[0][1])

            perm_notices = []
            token_path = tmp_dir / "tray.token"
            token_path.write_text("dummy", encoding="utf-8")
            with patch.object(sys, "frozen", True, create=True), \
                 patch.object(Path, "read_text", side_effect=PermissionError("access denied")), \
                 patch.object(tray, "_show_user_error", lambda t, m: perm_notices.append((t, m)) or True):
                tray.main(tmp_dir)
            self.assertEqual(len(perm_notices), 1)
            self.assertIn("Không đọc được tray.token", perm_notices[0][1])

            self.assertTrue(tray._path_missing(tmp_dir / "does_not_exist.bin"))
            with patch.object(Path, "stat", side_effect=PermissionError("access denied")):
                self.assertFalse(tray._path_missing(tmp_dir / "identity.bin"))

    def test_bug18_duplicate_guard_reenroll_and_tray_preflight_in_scripts(self):
        install_src = (ROOT / "install-service.ps1").read_text(encoding="utf-8")
        update_src = (ROOT / "update-service.ps1").read_text(encoding="utf-8")
        cai_cmd = (ROOT / "lab/portable/1-CAI-HOAC-CAP-NHAT.cmd").read_text(encoding="utf-8")
        khay_cmd = (ROOT / "lab/portable/2-MO-KHAY-OGK.cmd").read_text(encoding="utf-8")

        self.assertIn("copy trung lap", install_src)
        self.assertIn("copy trung lap", update_src)
        self.assertIn("identity.bin", update_src)
        self.assertIn("setup-service", update_src)
        self.assertIn("OGKService (2).exe", cai_cmd)
        self.assertIn("RUNNING", khay_cmd)
        self.assertIn("tray.token", khay_cmd)

    def test_bug19_reenroll_uses_source_cli_cwd_fallback_and_clean_exit(self):
        update_src = (ROOT / "update-service.ps1").read_text(encoding="utf-8")
        source_cli_pos = update_src.find("$sourceCli = Join-Path $source 'OGKAgent.exe'")
        self.assertNotEqual(source_cli_pos, -1)
        self.assertIn("& $sourceCli setup-service", update_src)
        self.assertLess(update_src.find("& $sourceCli setup-service"), update_src.find("& $installedTray setup-service"))

        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp)
            profile = pkg / "ket-noi-lab"
            profile.mkdir()
            (profile / "may-chu.json").write_text(
                json.dumps({"host": "192.168.56.1", "port": 8444}),
                encoding="utf-8",
            )
            cert_path = profile / "may-chu.pem"
            # Generate minimal dummy cert test via patching PEM_cert_to_DER_cert
            cert_path.write_text("DUMMY", encoding="utf-8")
            missing_root = pkg / "installed_without_profile"
            missing_root.mkdir()
            prev_cwd = os.getcwd()
            try:
                os.chdir(pkg)
                with patch.object(lab3, "ROOT", missing_root), \
                     patch.object(lab3.ssl, "PEM_cert_to_DER_cert", return_value=b"der-bytes"):
                    cert, host, port = lab3.enrollment_server()
                self.assertEqual(cert.resolve(), cert_path.resolve())
                self.assertEqual(host, "192.168.56.1")
                self.assertEqual(port, 8444)
            finally:
                os.chdir(prev_cwd)

        with tempfile.TemporaryDirectory() as tmp:
            err = io.StringIO()
            with patch.object(sys, "argv", ["OGKAgent.exe", "setup-service"]), \
                 patch.object(lab3, "HOME", Path(tmp)), \
                 patch.object(lab3, "enrollment_server", return_value=(Path(tmp) / "c.pem", "192.168.56.1", 8444)), \
                 patch.object(lab3, "check_server_reachable", side_effect=ValueError("Không kết nối được máy chủ")), \
                 contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit) as cm:
                    lab3.main()
            self.assertEqual(cm.exception.code, 1)
            self.assertIn("Lỗi ghép thiết bị:", err.getvalue())
            self.assertIn("Không kết nối được máy chủ", err.getvalue())

    @unittest.skipUnless(sys.platform == "win32", "Windows batch execution check")
    def test_bug20_mo_khay_cmd_valid_batch_syntax_and_direct_token_read(self):
        khay_path = ROOT / "lab" / "portable" / "2-MO-KHAY-OGK.cmd"
        khay_src = khay_path.read_text(encoding="utf-8")
        self.assertNotIn('if not exist "%ProgramData%\\OGK-Lab3\\tray.token"', khay_src)
        self.assertNotIn('type "%ProgramData%\\OGK-Lab3\\tray.token"', khay_src)
        self.assertIn('< "%ProgramData%\\OGK-Lab3\\tray.token" ver >nul', khay_src)

        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp)
            script = pkg / "2-MO-KHAY-OGK.cmd"
            shutil.copyfile(khay_path, script)

            # Case 1: missing bin\OGKAgent.exe
            res1 = subprocess.run(
                ["cmd.exe", "/c", str(script)],
                input="\n",
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res1.returncode, 1)
            self.assertIn("Khong tim thay", res1.stdout)
            self.assertNotIn("was unexpected at this time", res1.stderr)

            # Case 2: duplicate OGKAgent (2).exe present
            (pkg / "bin").mkdir()
            (pkg / "bin" / "OGKAgent.exe").write_bytes(b"")
            (pkg / "bin" / "OGKAgent (2).exe").write_bytes(b"")
            res2 = subprocess.run(
                ["cmd.exe", "/c", str(script)],
                input="\n",
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res2.returncode, 1)
            self.assertIn("Phat hien tep trung ten", res2.stdout)
            self.assertNotIn("was unexpected at this time", res2.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
