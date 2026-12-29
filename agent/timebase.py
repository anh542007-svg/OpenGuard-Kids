"""Continuity marker for the current boot. It stays inside the local cache."""
import ctypes
import os
from pathlib import Path
import uuid


def boot_marker():
    if os.name=="nt":
        # SYSTEM_BOOT_ENVIRONMENT_INFORMATION begins with BootIdentifier (a GUID).
        try:
            data=ctypes.create_string_buffer(64)
            length=ctypes.c_ulong()
            status=ctypes.windll.ntdll.NtQuerySystemInformation(90,ctypes.byref(data),len(data),ctypes.byref(length))
            if status==0 and length.value>=16: return str(uuid.UUID(bytes_le=data.raw[:16]))
        except (AttributeError,OSError,ValueError):
            pass
    else:
        try: return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError: pass
    return None


def restore_anchor(state,last_sync,mono,wall,boot):
    anchor=max(state.get("stamp",0),last_sync)
    prior=state.get("mono")
    continuous=bool(boot and state.get("boot")==boot and prior is not None and mono>=prior)
    if continuous: anchor+=mono-prior
    return anchor,not continuous or anchor-last_sync>3*86400 or wall-last_sync>3*86400


def observe_wall(cache,trusted,wall,was_drifting):
    offset=wall-trusted
    drifting=abs(offset)>120
    if drifting and not was_drifting:
        cache.put("last_clock_warning",int(trusted))
        cache.put("clock_offset_sec",round(offset))
    return drifting
