"""Regression tests for Phase 1 fixes (#5 tray refresh, #10 plus15 deficit, #11 browsers, F4 uninstall order)."""
from contextlib import closing
from datetime import datetime
import hashlib
import importlib.util
from pathlib import Path
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

from agent.engine import VN, tick
from agent import maintenance, runtime
from server.db import ROOT


def _load_win_tray_with_mock_gui():
    gui = types.ModuleType("win32gui")
    gui.error = type("FakeWin32Error", (OSError,), {})
    gui.NIM_ADD = 0
    gui.NIM_MODIFY = 1
    gui.Shell_NotifyIcon = lambda action, icon: None
    gui.PostQuitMessage = lambda code: None
    con = types.ModuleType("win32con")
    con.WM_USER = 0x400
    con.WM_CLOSE = 0x10
    con.WM_LBUTTONUP = 0x202
    con.WM_RBUTTONUP = 0x205
    api = types.ModuleType("win32api")
    with patch.dict(sys.modules, {"win32gui": gui, "win32con": con, "win32api": api}):
        spec = importlib.util.spec_from_file_location("_ogk_win_tray_p1", ROOT / "agent/win_tray.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module, gui


class Phase1FixTests(unittest.TestCase):
    def test_win_tray_refresh_readds_on_modify_failure(self):
        mod, gui = _load_win_tray_with_mock_gui()
        tray = mod.WindowsTrayIcon.__new__(mod.WindowsTrayIcon)
        tray.events = queue.SimpleQueue()
        tray.hwnd = 1
        tray.error = None
        tray.icon = (1,)
        tray._stopped = threading.Event()
        tray._icon_lock = threading.Lock()
        calls = []

        def fake_shell(action, icon):
            calls.append(action)
            if action == gui.NIM_MODIFY:
                raise gui.error("temporary shell miss")

        with patch.object(mod, "active_console_pid", return_value=True), patch.object(mod.win32gui, "Shell_NotifyIcon", side_effect=fake_shell):
            self.assertTrue(tray.refresh())
        self.assertEqual(calls, [gui.NIM_MODIFY, gui.NIM_ADD])

        tray._stopped.set()
        self.assertFalse(tray.refresh())

    def test_tray_pulse_tolerates_transient_refresh_failures(self):
        from agent.tray import Tray

        obj = Tray.__new__(Tray)
        obj._is_session_connected = lambda: True
        obj.tray_icon = types.SimpleNamespace(refresh=lambda: False)
        obj.tray_icon_failures = 0
        closed = []
        obj.close = lambda: closed.append(True)
        for _ in range(9):
            obj.pulse()
        self.assertEqual(closed, [])
        obj.pulse()
        self.assertEqual(closed, [True])

    def test_plus15_covers_over_quota_deficit_and_keeps_normal_behavior(self):
        stamp = datetime(2026, 12, 8, 15, 0, tzinfo=VN).timestamp()
        with tempfile.TemporaryDirectory() as tmp:
            cache = runtime.Cache(Path(tmp) / "cache.db")
            with closing(cache.db):
                # Normal case: bonus goes 0 -> 15
                core = runtime.Runtime.__new__(runtime.Runtime)
                core.lock = threading.RLock()
                core.cache = cache
                core.state = {"day": "2026-12-08", "used": 0.0, "bonus": 0, "warned": [], "grace": 0.0}
                core.messages = []
                core.policy = {"version": 1, "rules": {"weekday_minutes": 60, "weekend_minutes": 60, "allowed_slots": [[1] * 48 for _ in range(7)]}}
                core.stamp = lambda: stamp
                core.event = lambda *a, **kw: None
                core.apply([{"id": "c1", "action": "plus15"}])
                self.assertEqual(core.state["bonus"], 15)

                # Over-quota deficit case (#10): used 30m, budget lowered to 10m -> -20m left
                core.policy["rules"]["weekday_minutes"] = 10
                core.state = {"day": "2026-12-08", "used": 1800.0, "bonus": 0, "warned": [], "grace": stamp - 10}
                core.apply([{"id": "c2", "action": "plus15"}])
                self.assertEqual(core.state["bonus"], 35)
                self.assertEqual(core.state["grace"], 0.0)
                left, reason, _ = tick(core.state, core.policy["rules"], stamp, 0, False, 0)
                self.assertEqual(left, 900)
                self.assertEqual(reason, "")

                # Second +15m adds another 15m -> 30m left
                core.apply([{"id": "c3", "action": "plus15"}])
                self.assertEqual(core.state["bonus"], 50)
                left2, reason2, _ = tick(core.state, core.policy["rules"], stamp, 0, False, 0)
                self.assertEqual(left2, 1800)
                self.assertEqual(reason2, "")

    def test_browsers_are_not_exempt_in_enforce_apps(self):
        from agent import tray

        class FakeProc:
            def __init__(self, pid, name, exe_path):
                self.pid = pid
                self._name = name
                self._exe = exe_path
                self.terminated = False

            def name(self):
                return self._name

            def exe(self):
                return self._exe

            def terminate(self):
                self.terminated = True

        with tempfile.TemporaryDirectory() as tmp:
            chrome_exe = Path(tmp) / "chrome.exe"
            chrome_exe.write_bytes(b"chrome-binary")
            st = chrome_exe.stat()
            fp = tray.executable_hash(str(chrome_exe), st.st_size, st.st_mtime_ns)
            proc = FakeProc(4321, "chrome.exe", str(chrome_exe))

            with patch.object(tray, "active_console_pid", return_value=True), patch.object(tray.win32gui, "EnumWindows", lambda cb, _: None), \
                 patch.object(tray.psutil, "process_iter", return_value=[types.SimpleNamespace(pid=4321, info={"name": "chrome.exe"})]), \
                 patch.object(tray.psutil, "Process", return_value=proc):
                killed = tray.enforce_apps([["chrome.exe", fp]], [], {})
            self.assertEqual(killed, "chrome.exe")
            self.assertTrue(proc.terminated)

    def test_uninstall_script_authenticates_before_stopping_service(self):
        src = (ROOT / "uninstall-service.ps1").read_text(encoding="utf-8")
        idx_auth = src.index("--authorize-only")
        idx_stop = src.index("Stop-Service -Name OGKLab3")
        idx_restore = src.index("-Restore")
        idx_finish = src.index("--finish-only")
        idx_delete = src.index("sc.exe delete OGKLab3")
        self.assertLess(idx_auth, idx_stop)
        self.assertLess(idx_stop, idx_restore)
        self.assertLess(idx_restore, idx_finish)
        self.assertLess(idx_finish, idx_delete)

    @unittest.skipUnless(sys.platform == "win32", "maintenance targets Windows lab path")
    def test_maintenance_authorize_only_runs_even_when_service_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / "identity.bin").write_bytes(b"dummy")
            with patch.object(maintenance, "HOME", home), \
                 patch.object(maintenance, "running", return_value=True), \
                 patch.object(maintenance, "release") as m_release:
                with patch.object(sys, "argv", ["maintenance", "uninstall", "--service", "--authorize-only", "--yes"]):
                    maintenance.main()
            m_release.assert_called_once_with(home, finish_wipe=False)

    @unittest.skipUnless(shutil.which("node"), "Node.js required to verify streaming JS SHA-256")
    def test_panel_streaming_sha256_matches_hashlib(self):
        html = (ROOT / "dashboard/panel.html").read_text(encoding="utf-8")
        self.assertNotIn("duoi 150 MiB", html)
        self.assertNotIn("dưới 150 MiB", html)
        m = re.search(r"const SHA256_K = .*?\n\}\n", html, re.S)
        self.assertIsNotNone(m)
        js_fn = m.group(0)
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "big.exe"
            # Multi-chunk boundary test (> 1.5 MiB + odd remainder across 55/64-byte padding)
            payload = (b"OGK-EXE-CHUNK-0123456789abcdef" * 52429) + b"\x00\xffXYZ"
            sample.write_bytes(payload)
            expected = hashlib.sha256(payload).hexdigest()
            expected_empty = hashlib.sha256(b"").hexdigest()
            expected_56 = hashlib.sha256(b"a" * 56).hexdigest()
            runner = Path(tmp) / "check.js"
            runner.write_text(
                js_fn
                + "\nconst fs = require('fs');\n"
                + "function h(buf, chunk) { const s = createStreamingSha256(); for (let i = 0; i < buf.length; i += chunk) s.update(buf.subarray(i, i + chunk)); return s.hex(); }\n"
                + f"const big = fs.readFileSync({str(sample)!r});\n"
                + "console.log(JSON.stringify([h(Buffer.alloc(0), 64), h(Buffer.from('a'.repeat(56)), 17), h(big, 131071)]));\n",
                encoding="utf-8",
            )
            res = subprocess.run(["node", str(runner)], capture_output=True, text=True, check=True)
            import json
            got_empty, got_56, got_big = json.loads(res.stdout.strip())
            self.assertEqual(got_empty, expected_empty)
            self.assertEqual(got_56, expected_56)
            self.assertEqual(got_big, expected)

    def test_exe_filename_allows_plus_and_parens_but_blocks_paths(self):
        from agent.usage import app_name

        for valid in ("notepad++.exe", "7zFM.exe", "setup (1).exe"):
            self.assertEqual(app_name(valid), valid.lower())
        for invalid in (r"C:\evil\notepad++.exe", "../notepad++.exe", "bad,app.exe", "notepad++.bat"):
            self.assertEqual(app_name(invalid), "")
        html = (ROOT / "dashboard/panel.html").read_text(encoding="utf-8")
        self.assertIn(r"/^[\w.+() -]{1,124}\.exe$/i", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
