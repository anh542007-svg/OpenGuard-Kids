"""Windows terminal-session helpers for multi-user transparency (NT1 / F5.9)."""
import ctypes
import os

NO_ACTIVE_SESSION = 0xFFFFFFFF


def active_console_session_id() -> int | None:
    """Return the active Windows console session ID, or None if no console is active."""
    if os.name != "nt":
        return None
    try:
        sid = int(ctypes.windll.kernel32.WTSGetActiveConsoleSessionId())
    except (OSError, AttributeError, ValueError, TypeError):
        return None
    if sid == NO_ACTIVE_SESSION or sid <= 0:
        return None
    return sid


def process_session_id(pid: int) -> int | None:
    """Return the Windows session ID owning `pid`, or None if unavailable."""
    if os.name != "nt" or not isinstance(pid, int) or isinstance(pid, bool) or not 0 < pid < NO_ACTIVE_SESSION:
        return None
    sid = ctypes.c_uint32()
    try:
        ok = ctypes.windll.kernel32.ProcessIdToSessionId(ctypes.c_uint32(pid), ctypes.byref(sid))
    except (OSError, AttributeError, ValueError, TypeError):
        return None
    if not ok:
        return None
    return int(sid.value)


def current_session_id() -> int | None:
    """Return the Windows session ID of the current process."""
    return process_session_id(os.getpid())


def resolve_tray_session(tray_pid: int, reported_session=None, *, pid_session_fn=process_session_id) -> int | None:
    """Resolve the tray's Windows session from the OS PID (authoritative)."""
    if pid_session_fn is not None:
        sid = pid_session_fn(tray_pid)
        if isinstance(sid, int) and not isinstance(sid, bool) and 0 <= sid < NO_ACTIVE_SESSION:
            return int(sid)
        return None
    if isinstance(reported_session, int) and not isinstance(reported_session, bool) and reported_session >= 0:
        return int(reported_session)
    return None


def is_active_session_tray(tray_pid: int, active_session: int | None, *, pid_session_fn=process_session_id) -> bool:
    """Return True iff `tray_pid` belongs to the active interactive Windows session (> 0)."""
    if active_session is None or active_session == NO_ACTIVE_SESSION or active_session <= 0:
        return False
    tray_sid = resolve_tray_session(tray_pid, pid_session_fn=pid_session_fn)
    return tray_sid is not None and tray_sid == active_session


def notify_session_message(title: str, message: str, *, session_id: int | None = None, timeout_sec: int = 10) -> bool:
    """Show a non-blocking Windows session notice from the service when no tray is active."""
    if os.name != "nt":
        return False
    sid = active_console_session_id() if session_id is None else session_id
    if sid is None or sid == NO_ACTIVE_SESSION or sid <= 0:
        return False
    title_text = str(title or "OGK")
    msg_text = str(message or "")
    title_bytes = len(title_text.encode("utf-16-le"))
    msg_bytes = len(msg_text.encode("utf-16-le"))
    response = ctypes.c_uint32()
    try:
        ok = ctypes.windll.wtsapi32.WTSSendMessageW(
            ctypes.c_void_p(0),
            ctypes.c_uint32(sid),
            ctypes.c_wchar_p(title_text),
            ctypes.c_uint32(title_bytes),
            ctypes.c_wchar_p(msg_text),
            ctypes.c_uint32(msg_bytes),
            ctypes.c_uint32(0x00000040),  # MB_OK | MB_ICONINFORMATION
            ctypes.c_uint32(max(1, int(timeout_sec))),
            ctypes.byref(response),
            ctypes.c_int(0),  # bWait = FALSE (non-blocking)
        )
        return bool(ok)
    except (OSError, AttributeError, ValueError, TypeError):
        return False
