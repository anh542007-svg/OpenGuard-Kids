"""Windows tray liveness policy.

A missing tray is NOT a stealth mode. The service stops after a bounded grace
period, while brief Tk/window-message stalls do not kill the core silently.
"""

TRAY_STALE_SECONDS = 5.0
TRAY_STOP_SECONDS = 20.0
TRAY_STARTUP_SECONDS = 60.0


def tray_lost(now: float, last_ui: float, started: float) -> bool:
    """Whether the core must stop for lack of a visible tray heartbeat."""
    if last_ui > 0:
        return now - last_ui > TRAY_STOP_SECONDS
    return now - started > TRAY_STARTUP_SECONDS


def session_tray_lost(now: float, mismatch_since: float) -> bool:
    """Whether the core must stop because the active Windows session has no visible tray."""
    return mismatch_since > 0 and (now - mismatch_since) > TRAY_STOP_SECONDS
