"""Small, testable helper for identifying GUI and explicitly named processes.

This is local metadata only; it never enumerates window titles or content.
"""
from functools import lru_cache
import os

from agent.usage import app_name


CATALOG_IGNORE = frozenset({
    "explorer.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "applicationframehost.exe",
    "textinputhost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "lockapp.exe",
    "logonui.exe",
    "systemsettings.exe",
    "taskmgr.exe",
    "dwm.exe",
    "ctfmon.exe",
    "conhost.exe",
    "ogk-service.exe",
    "ogkagent.exe",
    "ogkservice.exe",
})


def positive_pid(pid):
    """Only pass a valid positive process ID to psutil.Process.

    A Windows HWND lookup can occasionally report invalid/signed IDs when
    a foreground window disappears or its process is unavailable.
    """
    return isinstance(pid, int) and not isinstance(pid, bool) and pid > 0


def window_app_pid(hwnd, *, owner_pid, process_name, child_windows, class_name, is_visible):
    """Resolve a UWP frame to its visible CoreWindow, never to the frame host.

    Callbacks keep the HWND/Windows-specific API outside this helper. Ambiguous
    or missing application windows are not attributed to an unrelated process.
    """
    if not hwnd:
        return None
    pid = owner_pid(hwnd)
    if not positive_pid(pid):
        return None
    if process_name(pid).lower() != "applicationframehost.exe":
        return pid
    candidates = set()
    for child in child_windows(hwnd):
        if not is_visible(child) or class_name(child).lower() != "windows.ui.core.corewindow":
            continue
        app_pid = owner_pid(child)
        if (positive_pid(app_pid) and app_pid != pid
                and process_name(app_pid).lower() != "applicationframehost.exe"):
            candidates.add(app_pid)
    return next(iter(candidates)) if len(candidates) == 1 else None


def candidate_pids(visible_pids, blocked_entries, processes, extra_names=(), *, blocked_groups=()):
    """Add PIDs whose executable names appear in a deny list or exhausted group.

    An MSIX/AppFrame window can be owned by a host process, while the actual
    application process has no top-level visible window. Scanning explicitly
    named processes handles that case without enforcing allow-lists on services.

    `processes`: iterable of (pid, executable name) pairs. Does not kill anything.
    """
    found = {pid for pid in visible_pids if positive_pid(pid)}
    names = (
        {str(pair[0]).lower() for pair in blocked_entries if len(pair) == 2}
        | {str(n).lower() for n in (*extra_names, *blocked_groups) if isinstance(n, str) and n}
    )
    if names:
        for pid, name in processes:
            if positive_pid(pid) and isinstance(name, str) and name.lower() in names:
                found.add(pid)
    return found


def should_catalog_app(name):
    """Return True if an executable basename is eligible for parent suggestions."""
    norm = app_name(name)
    return bool(norm and norm not in CATALOG_IGNORE)


def normalize_original_filename(raw):
    """Normalize PE OriginalFilename into a validated lowercase .exe basename."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().strip("\x00").replace("/", "\\").rsplit("\\", 1)[-1].lower()
    if cleaned.endswith(".exe.mui"):
        cleaned = cleaned[:-4]
    return app_name(cleaned)


def is_renamed_executable(exe_name, original_name):
    """Return True when the running executable name differs from PE OriginalFilename."""
    exe = app_name(exe_name)
    orig = normalize_original_filename(original_name)
    return bool(exe and orig and exe != orig)


@lru_cache(maxsize=256)
def extract_original_filename(path, size, mtime):
    """Read PE FileVersionInfo OriginalFilename safely without scanning private content."""
    if os.name != "nt" or not path:
        return ""
    try:
        import win32api
        translations = win32api.GetFileVersionInfo(path, r"\VarFileInfo\Translation") or ()
        if not translations:
            translations = ((0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0))
        for lang, codepage in translations:
            raw = win32api.GetFileVersionInfo(path, f"\\StringFileInfo\\{lang:04X}{codepage:04X}\\OriginalFilename")
            norm = normalize_original_filename(raw)
            if norm:
                return norm
    except Exception:
        return ""
    return ""
