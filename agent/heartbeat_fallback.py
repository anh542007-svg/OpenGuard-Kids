"""Best-effort tray heartbeat when the Tk event loop is temporarily stalled.

The backup uses a separate thread and does NOT call into Tcl/Tk.  A heartbeat
is sent ONLY if the real Windows tray icon can still be refreshed.  Losing the
icon therefore still makes the core's watchdog stop enforcement, as required
by the no-hidden-agent design.
"""
from __future__ import annotations

import threading
import time
from typing import Callable

GUI_PULSE_GRACE = 2.5
BACKUP_POLL_SECONDS = 1.0


def needs_backup(now: float, last_gui_pulse: float) -> bool:
    return last_gui_pulse <= 0 or now - last_gui_pulse >= GUI_PULSE_GRACE


class HeartbeatFallback:
    def __init__(self, *, icon_ok: Callable[[], bool], collect: Callable[[], dict],
                 send: Callable[[dict], None], gui_pulse: Callable[[], float],
                 log: Callable[[str], None], stop: threading.Event | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 wake_ui: Callable[[], None] | None = None):
        self.icon_ok = icon_ok
        self.collect = collect
        self.send = send
        self.gui_pulse = gui_pulse
        self.log = log
        self.stop = stop or threading.Event()
        self.clock = clock
        self.wake_ui = wake_ui
        self._wake_error = None
        self.thread = None
        self.last_result = None

    def once(self) -> str:
        """Perform one check; returns ui, sent or no_icon.

        Not a Tk callback. All injected operations must be free of Tk calls.
        """
        if not needs_backup(self.clock(), self.gui_pulse()):
            return 'ui'
        if not self.icon_ok():
            return 'no_icon'
        # Never let a stuck GUI event loop suppress the independent heartbeat:
        # notify the local core first and try to wake Tk only afterwards.
        self.send(self.collect())
        if self.wake_ui is not None:
            try:
                self.wake_ui()
            except Exception as exc:
                error = type(exc).__name__ + ': ' + str(exc)
                if error != self._wake_error:
                    self.log('OGK TRAY: Không đánh thức được giao diện: ' + error)
                self._wake_error = error
            else:
                self._wake_error = None
        return 'sent'

    def _run(self):
        while not self.stop.wait(BACKUP_POLL_SECONDS):
            try:
                result = self.once()
                if result != self.last_result:
                    if result == 'sent':
                        self.log('OGK TRAY: Giao diện cập nhật chậm; đã bật nhịp tim dự phòng.')
                    elif result == 'ui' and self.last_result == 'sent':
                        self.log('OGK TRAY: Nhịp tim giao diện đã phục hồi.')
                    elif result == 'no_icon':
                        self.log('OGK TRAY: Không xác minh được biểu tượng khay; không gửi nhịp tim dự phòng.')
                self.last_result = result
            except Exception as exc:
                current = type(exc).__name__ + ': ' + str(exc)
                if self.last_result != current:
                    self.log('OGK TRAY: Lỗi nhịp tim dự phòng: ' + current)
                self.last_result = current

    def start(self):
        if self.thread is not None:
            raise RuntimeError('HeartbeatFallback đã khởi động')
        self.thread = threading.Thread(target=self._run, name='OGK-Backup-Tray-Heartbeat', daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread is not None and self.thread is not threading.current_thread():
            self.thread.join(timeout=3)
