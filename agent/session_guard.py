"""Fail-open for the physical Windows console: never control another session.

A PID and session ID are liveness checks, not authentication. The existing IPC
bearer token still authenticates the tray. Unknown/transitioning sessions are
not treated as a visible tray. Remote Desktop is outside this console policy.
"""
import ctypes
from ctypes import wintypes


NO_CONSOLE = 0xFFFFFFFF


def console_session(kernel=None):
    if kernel is None:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel.WTSGetActiveConsoleSessionId
    query.argtypes = []
    query.restype = wintypes.DWORD
    value = int(query())
    return value if 0 < value < NO_CONSOLE else None


def process_session(pid, kernel=None):
    if isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid < NO_CONSOLE:
        return None
    if kernel is None:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel.ProcessIdToSessionId
    query.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    query.restype = wintypes.BOOL
    value = wintypes.DWORD()
    if not query(pid, ctypes.byref(value)):
        return None
    return value.value if 0 < value.value < NO_CONSOLE else None


def active_console_pid(pid):
    """Check the tray is in the currently attached physical console session."""
    try:
        current = console_session()
        return (current is not None and process_session(pid) == current
                and console_session() == current)
    except (AttributeError, OSError, ValueError, TypeError, OverflowError):
        return False
