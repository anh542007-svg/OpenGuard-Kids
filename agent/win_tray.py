"""Windows tray icon isolated from Tk's Tcl/Tk message loop.

The native HWND belongs to a dedicated Win32 message-pump thread.  Its WndProc
NEVER calls Tkinter.  Messages are forwarded through a Queue which Tk polls
via root.after() on the Tk-owning thread.
"""

import os
from agent.session_guard import active_console_pid
import threading

import win32api
import win32con
import win32gui


class WindowsTrayIcon:
    CALLBACK = win32con.WM_USER + 21
    WM_WTSSESSION_CHANGE = 0x02B1
    WTS_REMOTE_CONNECT = 3
    WTS_REMOTE_DISCONNECT = 4
    WTS_CONSOLE_CONNECT = 5
    WTS_CONSOLE_DISCONNECT = 6
    WTS_SESSION_LOCK = 7
    WTS_SESSION_UNLOCK = 8

    def __init__(self, icon_file, events):
        self.icon_file = str(icon_file)
        self.events = events
        self.hwnd = None
        self.icon = None
        self.brand_icon = None
        self.wts_ready = False
        self.session_locked = threading.Event()
        self.session_disconnected = threading.Event()
        self.startup_notified = False
        self.error = None
        self._ready = threading.Event()
        self._stopped = threading.Event()
        self._closing = False
        self._icon_lock = threading.Lock()
        self._thread = threading.Thread(target=self._message_loop, name="OGK-Win32-Tray", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=10):
            raise RuntimeError("Windows không tạo được biểu tượng khay trong 10 giây")
        if self.error is not None:
            raise RuntimeError("Không thể hiển thị biểu tượng OGK: " + str(self.error))
        if self.hwnd is None or self.icon is None:
            raise RuntimeError("Chưa tạo được biểu tượng khay OGK")

    def _message_loop(self):
        import ctypes
        try:
            wc = win32gui.WNDCLASS()
            wc.hInstance = win32api.GetModuleHandle(None)
            wc.lpszClassName = "OGKTray" + str(os.getpid())
            explorer_created = win32gui.RegisterWindowMessage("TaskbarCreated")
            wc.lpfnWndProc = {
                self.CALLBACK: self._clicked,
                explorer_created: self._restore,
                self.WM_WTSSESSION_CHANGE: self._session_changed,
                win32con.WM_CLOSE: self._shutdown,
            }
            atom = win32gui.RegisterClass(wc)
            self.hwnd = win32gui.CreateWindow(atom, "OGK Tray", 0, 0, 0, 0, 0, 0, 0, wc.hInstance, None)
            self.brand_icon = win32gui.LoadImage(0, self.icon_file, win32con.IMAGE_ICON, 0, 0,
                                                win32con.LR_LOADFROMFILE | win32con.LR_DEFAULTSIZE)
            self.icon = (self.hwnd, 1, win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP,
                         self.CALLBACK, self.brand_icon, "OGK • Đồng hành cùng em")
            win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, self.icon)
            self.startup_notified = self.notify(
                "OGK đang hoạt động",
                "Biểu tượng OGK hiển thị trên khay hệ thống theo quy tắc gia đình.",
            )
            self.wts_ready = bool(ctypes.windll.wtsapi32.WTSRegisterSessionNotification(
                ctypes.c_void_p(self.hwnd), 0))
            self._ready.set()
            # No WM_TIMER here: the Tk UI does heartbeat with root.after.
            win32gui.PumpMessages()
        except Exception as exc:
            self.error = exc
            self.events.put(("fatal", str(exc)))
        finally:
            self._ready.set()
            self._dispose()
            self._stopped.set()

    def _dispose(self):
        import ctypes
        if self.icon is not None:
            try:
                win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (self.hwnd, 1))
            except (OSError, win32gui.error):
                pass
            self.icon = None
        if self.wts_ready and self.hwnd is not None:
            try:
                ctypes.windll.wtsapi32.WTSUnRegisterSessionNotification(ctypes.c_void_p(self.hwnd))
            except OSError:
                pass
            self.wts_ready = False
        if self.brand_icon is not None:
            try:
                win32gui.DestroyIcon(self.brand_icon)
            except (OSError, win32gui.error):
                pass
            self.brand_icon = None
        if self.hwnd is not None:
            try:
                win32gui.DestroyWindow(self.hwnd)  # owner Win32 thread only
            except (OSError, win32gui.error):
                pass
            self.hwnd = None

    def _clicked(self, hwnd, msg, wparam, lparam):
        if lparam in (win32con.WM_LBUTTONUP, win32con.WM_RBUTTONUP):
            self.events.put(("show", None))
        return 0

    def _session_changed(self, hwnd, msg, wparam, lparam):
        disc = getattr(self, "session_disconnected", None)
        if wparam == self.WTS_SESSION_LOCK:
            self.session_locked.set()
            self.events.put(("locked", None))
        elif wparam == self.WTS_SESSION_UNLOCK:
            self.session_locked.clear()
        elif wparam in (self.WTS_CONSOLE_DISCONNECT, self.WTS_REMOTE_DISCONNECT):
            if disc is not None:
                disc.set()
            self.events.put(("session_disconnect", None))
        elif wparam in (self.WTS_CONSOLE_CONNECT, self.WTS_REMOTE_CONNECT):
            if disc is not None:
                disc.clear()
            self.events.put(("session_connect", None))
        return 0

    def notify(self, title, message, timeout_ms=8000):
        """Show a non-stealth Windows tray balloon notification."""
        if self.error is not None or self._stopped.is_set() or self.hwnd is None or self.icon is None:
            return False
        lock = getattr(self, "_icon_lock", None)
        if lock is not None:
            lock.acquire()
        try:
            if self.error is not None or self._stopped.is_set() or self.hwnd is None or self.icon is None:
                return False
            flags = win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP | win32gui.NIF_INFO
            payload = (
                self.hwnd,
                1,
                flags,
                self.CALLBACK,
                self.brand_icon,
                "OGK • Đồng hành cùng em",
                str(message)[:255],
                int(timeout_ms),
                str(title)[:63],
                win32gui.NIIF_INFO,
            )
            win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, payload)
            return True
        except (OSError, win32gui.error, AttributeError):
            return False
        finally:
            if lock is not None:
                lock.release()

    def _restore(self, hwnd, msg, wparam, lparam):
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, self.icon)
        except (OSError, win32gui.error):
            self.events.put(("fatal", "Không khôi phục được biểu tượng khay OGK"))
        return 0

    def _shutdown(self, hwnd, msg, wparam, lparam):
        win32gui.PostQuitMessage(0)
        return 0

    def refresh(self):
        """Refresh icon (from Tk or fallback thread), re-adding if Explorer dropped it."""
        if not active_console_pid(os.getpid()):
            return False
        if self.error is not None or self._stopped.is_set() or self.icon is None:
            return False
        lock = getattr(self, "_icon_lock", None)
        if lock is not None:
            lock.acquire()
        try:
            if self.error is not None or self._stopped.is_set() or self.icon is None:
                return False
            try:
                win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, self.icon)
                return True
            except (OSError, win32gui.error):
                # Explorer taskbar refreshes or window state changes can drop an
                # icon before TaskbarCreated arrives; try re-adding cleanly.
                try:
                    win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, self.icon)
                    return True
                except (OSError, win32gui.error):
                    return False
        finally:
            if lock is not None:
                lock.release()

    def close(self):
        if self._closing:
            return
        self._closing = True
        if self.hwnd is not None and not self._stopped.is_set():
            try:
                win32gui.PostMessage(self.hwnd, win32con.WM_CLOSE, 0, 0)
            except (OSError, win32gui.error):
                pass
        self._thread.join(timeout=5)
