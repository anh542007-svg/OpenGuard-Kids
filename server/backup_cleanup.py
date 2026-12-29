"""Remove the obsolete v7 migration database, never the live database or source backup."""
import stat
from pathlib import Path


def _plain(path, directory=False):
    s = path.lstat()
    if (getattr(s, 'st_file_attributes', 0) & 0x400 or
            not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))):
        raise OSError('Unsafe legacy migration backup path; administrator must inspect it')


def cleanup_legacy_backup(data):
    folder = Path(data) / 'f3_schema_backup_v7'
    try:
        _plain(folder, directory=True)
    except FileNotFoundError:
        return 0
    targets = []
    for name in ('server.sqlite3', 'server.sqlite3-wal', 'server.sqlite3-shm', 'server.sqlite3-journal'):
        path = folder / name
        try:
            _plain(path)
        except FileNotFoundError:
            continue
        targets.append(path)
    for path in targets:
        path.unlink(missing_ok=True)
    return len(targets)
