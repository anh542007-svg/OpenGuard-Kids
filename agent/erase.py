"""Finish an interrupted, authenticated cache purge before reopening the local SQLite DB."""
from pathlib import Path

from agent.probe import LabClient


def finish(directory):
    from agent.runtime import unprotect
    base = Path(directory)
    marker=base/"wipe.bin"
    if not marker.exists():
        return False
    identity=unprotect(marker.read_bytes())
    for name in ("cache.db-wal","cache.db-shm","cache.db-journal","cache.db","identity.bin","new.bin","wipe.tmp","tray.token"):
        (base/name).unlink(missing_ok=True)
    for entry in base.iterdir():
        try:
            if entry.is_symlink() or not entry.is_file():
                continue
            low = entry.name.lower()
            if low.startswith("cache.db.") or (".sqlite" in low and ("v7" in low or ".bak" in low)):
                entry.unlink(missing_ok=True)
        except OSError:
            raise
    client=LabClient(base/"tls.pem",identity.get("server_port",8443),identity.get("server_host","127.0.0.1"))
    client.request("/device/wipe-status?ack=true",{},identity["refresh_token"])
    marker.unlink()
    return True
