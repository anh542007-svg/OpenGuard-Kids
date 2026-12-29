"""Thread-isolation regressions for the fatal Tkinter/Win32 message-loop crash.

These tests intentionally run without Windows; actual UI behavior must still be
verified with 3-agent.cmd on the target Windows machine.
"""
import ast
import importlib.util
import queue
import sys
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class WindowsTrayIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        gui = types.ModuleType("win32gui")
        gui.error = type("FakeWin32Error", (OSError,), {})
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
            spec = importlib.util.spec_from_file_location("_ogk_win_tray_test", ROOT / "agent/win_tray.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        cls.tray_class = module.WindowsTrayIcon
        cls.con, cls.gui = con, gui

    def make_tray(self):
        tray = self.tray_class.__new__(self.tray_class)
        tray.events = queue.SimpleQueue()
        tray.hwnd = 1
        tray.error = None
        tray.icon = (1,)
        tray._stopped = threading.Event()
        tray.session_locked = threading.Event()
        return tray

    def test_native_click_is_queued_not_direct_ui_call(self):
        tray = self.make_tray()
        self.assertEqual(tray._clicked(1, tray.CALLBACK, 0, self.con.WM_LBUTTONUP), 0)
        self.assertEqual(tray.events.get_nowait(), ("show", None))

    def test_windows_lock_notification_is_queued(self):
        tray = self.make_tray()
        tray._session_changed(1, tray.WM_WTSSESSION_CHANGE, tray.WTS_SESSION_LOCK, 0)
        self.assertEqual(tray.events.get_nowait(), ("locked", None))

    def test_unlock_clears_native_locked_state(self):
        tray = self.make_tray()
        tray._session_changed(1, tray.WM_WTSSESSION_CHANGE, tray.WTS_SESSION_LOCK, 0)
        self.assertTrue(tray.session_locked.is_set())
        tray._session_changed(1, tray.WM_WTSSESSION_CHANGE, tray.WTS_SESSION_UNLOCK, 0)
        self.assertFalse(tray.session_locked.is_set())

    def test_nonlock_notification_does_not_create_event(self):
        tray = self.make_tray()
        tray._session_changed(1, tray.WM_WTSSESSION_CHANGE, 8, 0)
        with self.assertRaises(queue.Empty):
            tray.events.get_nowait()

    def test_icon_failure_stops_heartbeat(self):
        tray = self.make_tray()
        tray._stopped.set()
        self.assertFalse(tray.refresh())

    def test_inactive_console_tray_does_not_refresh(self):
        tray = self.make_tray()
        with patch.dict(tray.refresh.__func__.__globals__, {"active_console_pid": lambda pid: False}):
            with patch.object(self.gui, "Shell_NotifyIcon") as notify:
                self.assertFalse(tray.refresh())
                notify.assert_not_called()

    def test_active_console_tray_still_refreshes(self):
        tray = self.make_tray()
        with patch.dict(tray.refresh.__func__.__globals__, {"active_console_pid": lambda pid: True}):
            with patch.object(self.gui, "Shell_NotifyIcon") as notify:
                self.assertTrue(tray.refresh())
                notify.assert_called_once()

    def test_native_timer_and_tk_interleaving_not_present(self):
        src = (ROOT / "agent/tray.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
        self.assertFalse(any(isinstance(n.func, ast.Attribute) and n.func.attr in {"SetTimer", "KillTimer", "PumpMessages"} for n in calls))
        self.assertIn("self.root.after(750,self.timer_tick)", src)
        self.assertIn('self.tray_events.get_nowait()', src)


if __name__ == "__main__":
    unittest.main()
