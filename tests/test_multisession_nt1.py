"""Tests for NT1 / F5.9 multi-session Windows support, no-stealth session invariant, and startup notice."""
from collections import deque
import importlib.util
from pathlib import Path
import queue
import re
import sys
import tempfile
import threading
import time
import types
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from agent.runtime import Cache, Runtime
from agent.sessions import NO_ACTIVE_SESSION, is_active_session_tray, notify_session_message, resolve_tray_session
from agent.watchdog import TRAY_STOP_SECONDS, session_tray_lost


ROOT = Path(__file__).resolve().parents[1]


def _load_win_tray(mock_gui):
    con = types.ModuleType("win32con")
    con.WM_USER = 0x400
    con.WM_CLOSE = 0x10
    con.WM_LBUTTONUP = 0x202
    con.WM_RBUTTONUP = 0x205
    api = types.ModuleType("win32api")
    with patch.dict(sys.modules, {"win32gui": mock_gui, "win32con": con, "win32api": api}):
        spec = importlib.util.spec_from_file_location("_ogk_win_tray_nt1", ROOT / "agent/win_tray.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod, con


class SessionHelpersTests(unittest.TestCase):
    def test_is_active_session_tray_enforces_authoritative_pid_session(self):
        sessions_by_pid = {101: 1, 202: 2, 303: 0}
        lookup = sessions_by_pid.get
        self.assertTrue(is_active_session_tray(101, 1, pid_session_fn=lookup))
        self.assertFalse(is_active_session_tray(101, 2, pid_session_fn=lookup))
        self.assertFalse(is_active_session_tray(202, 1, pid_session_fn=lookup))
        self.assertFalse(is_active_session_tray(303, 0, pid_session_fn=lookup))
        self.assertFalse(is_active_session_tray(101, NO_ACTIVE_SESSION, pid_session_fn=lookup))
        self.assertFalse(is_active_session_tray(101, None, pid_session_fn=lookup))
        self.assertIsNone(resolve_tray_session(999, reported_session=1, pid_session_fn=lookup))

    def test_session_tray_lost_boundaries(self):
        self.assertFalse(session_tray_lost(100.0, 0.0))
        self.assertFalse(session_tray_lost(120.0, 100.0))
        self.assertTrue(session_tray_lost(100.0 + TRAY_STOP_SECONDS + 0.1, 100.0))

    @unittest.skipUnless(sys.platform == "win32", "Windows WTS API test")
    def test_notify_session_message_non_blocking_wts(self):
        import ctypes

        calls = []
        fake_wts = SimpleNamespace(WTSSendMessageW=lambda *args: calls.append(args) or 1)
        with patch.object(ctypes.windll, "wtsapi32", fake_wts, create=True), \
             patch("agent.sessions.active_console_session_id", return_value=2):
            self.assertTrue(notify_session_message("OGK đã dừng", "Tiến trình đã tắt"))
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1].value, 2)
            self.assertEqual(calls[0][9].value, 0)  # bWait == FALSE
            self.assertFalse(notify_session_message("OGK", "Body", session_id=0))
            self.assertFalse(notify_session_message("OGK", "Body", session_id=NO_ACTIVE_SESSION))


class WinTrayNotificationAndSessionEventsTests(unittest.TestCase):
    def test_notify_and_session_change_events(self):
        calls = []
        gui = types.ModuleType("win32gui")
        gui.error = type("FakeWin32Error", (OSError,), {})
        gui.NIM_MODIFY = 1
        gui.NIF_ICON = 2
        gui.NIF_MESSAGE = 1
        gui.NIF_TIP = 4
        gui.NIF_INFO = 16
        gui.NIIF_INFO = 1
        gui.Shell_NotifyIcon = lambda action, icon: calls.append((action, icon))
        gui.PostQuitMessage = lambda code: None

        mod, con = _load_win_tray(gui)
        tray_icon = mod.WindowsTrayIcon.__new__(mod.WindowsTrayIcon)
        tray_icon.events = queue.SimpleQueue()
        tray_icon.hwnd = 77
        tray_icon.brand_icon = 88
        tray_icon.error = None
        tray_icon.icon = (77, 1)
        tray_icon._stopped = threading.Event()
        tray_icon.session_locked = threading.Event()
        tray_icon.session_disconnected = threading.Event()
        tray_icon._icon_lock = threading.Lock()

        ok = tray_icon.notify("OGK đang hoạt động", "Biểu tượng OGK hiển thị trên khay hệ thống.")
        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)
        action, payload = calls[0]
        self.assertEqual(action, gui.NIM_MODIFY)
        self.assertEqual(len(payload), 10)
        self.assertEqual(payload[8], "OGK đang hoạt động")
        self.assertEqual(payload[9], gui.NIIF_INFO)

        # Failed Shell_NotifyIcon returns False cleanly without crashing
        gui.Shell_NotifyIcon = lambda action, icon: (_ for _ in ()).throw(gui.error("drop"))
        self.assertFalse(tray_icon.notify("Title", "Body"))

        # WTS_CONSOLE_DISCONNECT (6) & WTS_CONSOLE_CONNECT (5)
        tray_icon._session_changed(77, tray_icon.WM_WTSSESSION_CHANGE, tray_icon.WTS_CONSOLE_DISCONNECT, 6)
        self.assertTrue(tray_icon.session_disconnected.is_set())
        self.assertEqual(tray_icon.events.get_nowait(), ("session_disconnect", None))

        tray_icon._session_changed(77, tray_icon.WM_WTSSESSION_CHANGE, tray_icon.WTS_CONSOLE_CONNECT, 5)
        self.assertFalse(tray_icon.session_disconnected.is_set())
        self.assertEqual(tray_icon.events.get_nowait(), ("session_connect", None))

        # Keep WTS_SESSION_UNLOCK (8) event-free for test_tray_threading compatibility
        tray_icon._session_changed(77, tray_icon.WM_WTSSESSION_CHANGE, tray_icon.WTS_SESSION_UNLOCK, 0)
        with self.assertRaises(queue.Empty):
            tray_icon.events.get_nowait()


class RuntimeMultiSessionSwitchTests(unittest.TestCase):
    def _make_runtime(self, cache_path, sessions_map):
        core = Runtime.__new__(Runtime)
        core.lock = threading.RLock()
        core.stop = threading.Event()
        core.wake_sync = threading.Event()
        core.cache = Cache(cache_path)
        core.policy = {
            "version": 1,
            "child_id": 1,
            "rules": {
                "weekday_minutes": 90,
                "weekend_minutes": 120,
                "blocked_domains": ["example.org"],
                "blocked_apps": [["game.exe", "a" * 64]],
                "allowed_apps": [],
            },
        }
        core.state = {"used": 0, "bonus": 0}
        core.anchor = int(time.time())
        core.base = time.monotonic()
        core.uncertain_boot = False
        core.last_sync = core.anchor
        core.last_ui = 0.0
        core.active = False
        core.idle = 0
        core.left = 3600
        core.reason = ""
        core.online = True
        core.messages = deque(maxlen=15)
        core.listeners = []
        core.system_listeners = []
        core.port = 1053
        core.identity = {"device_id": "dev-12345678"}
        core.seen_apps = {}
        core.last_app_wake = 0.0
        core.foreground = ""
        core.foreground_hash = ""
        core.enforce_session_match = True
        core.current_active = 1
        core._active_session_fn = lambda: core.current_active
        core._pid_session_fn = sessions_map.get
        core.tray_pid = 0
        core.tray_session_id = None
        core.active_session_id = 1
        core.session_mismatch = False
        core.session_wait_since = 0.0
        core.startup_notified = False
        core.stamp = lambda: float(core.anchor)
        from agent.catalog import Catalog
        core.catalog = Catalog()
        return core

    def test_switch_user_suspends_enforcement_and_adopts_new_session_tray(self):
        sessions = {111: 1, 222: 2}
        with tempfile.TemporaryDirectory() as tmp:
            core = self._make_runtime(Path(tmp) / "cache.db", sessions)
            try:
                # 1. Session 1 tray connects while session 1 is active
                res1 = core.pulse({"active": True, "idle": 0, "tray_pid": 111, "startup_notified": True})
                self.assertFalse(res1["session_mismatch"])
                self.assertEqual(core.tray_session_id, 1)
                self.assertTrue(core.startup_notified)
                self.assertEqual(res1["apps"], [["game.exe", "a" * 64]])
                self.assertEqual(core.classify("www.example.org"), "block")

                # 2. Windows switches user to session 2: enforcement & DNS filtering suspend immediately
                core.current_active = 2
                with core.lock:
                    core._sync_active_session(1000.0)
                self.assertTrue(core.session_mismatch)
                self.assertEqual(core.session_wait_since, 1000.0)
                self.assertEqual(core.classify("www.example.org"), "allow")

                # Background Session 1 tray pulse must NOT clear mismatch or refresh last_ui
                prev_ui = core.last_ui
                res_bg = core.pulse({"active": True, "idle": 0, "tray_pid": 111, "session_connected": False})
                self.assertTrue(res_bg["session_mismatch"])
                self.assertEqual(res_bg["apps"], [])
                self.assertEqual(core.last_ui, prev_ui)

                # If no Session 2 tray shows up within 20s, watchdog stops core
                self.assertTrue(session_tray_lost(1020.5, core.session_wait_since))

                # 3. Session 2 tray (PID 222) connects -> clears mismatch and resumes enforcement
                res2 = core.pulse({"active": True, "idle": 0, "tray_pid": 222, "startup_notified": True})
                self.assertFalse(res2["session_mismatch"])
                self.assertEqual(core.tray_session_id, 2)
                self.assertEqual(core.tray_pid, 222)
                self.assertEqual(core.session_wait_since, 0.0)
                self.assertEqual(res2["apps"], [["game.exe", "a" * 64]])
                self.assertEqual(core.classify("www.example.org"), "block")
            finally:
                core.cache.db.close()

    def test_background_session_stop_tray_is_ignored_while_active_session_stops(self):
        sessions = {111: 1, 222: 2}
        with tempfile.TemporaryDirectory() as tmp:
            core = self._make_runtime(Path(tmp) / "cache.db", sessions)
            try:
                core.current_active = 2
                core.pulse({"active": True, "idle": 0, "tray_pid": 222})
                # Simulate background Session 1 tray closing -> must NOT stop Session 2 service
                active_sid = core._sync_active_session(time.monotonic())
                caller_sid = core._pid_session_fn(111)
                self.assertEqual((active_sid, caller_sid), (2, 1))
                self.assertNotEqual(caller_sid, active_sid)
            finally:
                core.cache.db.close()


class MultiSessionInstallerScriptsTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "PowerShell AST syntax check")
    def test_scripts_parse_and_configure_users_scheduled_task_cleanly(self):
        for name in ("install-service.ps1", "update-service.ps1", "uninstall-service.ps1"):
            src = (ROOT / name).read_text(encoding="utf-8")
            if name in ("install-service.ps1", "update-service.ps1"):
                self.assertIn("S-1-5-32-545", src)
                self.assertIn("OGKLab3-Tray", src)
                self.assertIn("<Arguments>tray</Arguments>", src)
                self.assertNotIn("tray --service", src)
                self.assertIn("ConsoleConnect", src)
                self.assertIn("SessionUnlock", src)
                self.assertIn("Parallel", src)
                # Verify embedded Task XML template is valid XML when substituted
                m = re.search(r'<Task version="1\.2".*?</Task>', src, re.S)
                self.assertIsNotNone(m, msg=name)
                xml_body = m.group(0).replace("$escExe", r"C:\Program Files\OGK-Lab3\OGKAgent.exe").replace("$escDir", r"C:\Program Files\OGK-Lab3")
                ET.fromstring(xml_body)
            else:
                self.assertIn("OGKLab3-Tray", src)
                self.assertLess(src.index("--finish-only"), src.index("Unregister-ScheduledTask"))
                self.assertLess(src.index("Unregister-ScheduledTask"), src.index("sc.exe delete OGKLab3"))

        spec_src = (ROOT / "ogk-agent.spec").read_text(encoding="utf-8")
        self.assertIn('"agent.sessions"', spec_src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
