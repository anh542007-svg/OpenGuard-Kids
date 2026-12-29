"""F3.4: obsolete migration data must not survive routine cleanup."""
import tempfile
import unittest
from pathlib import Path
from server.backup_cleanup import cleanup_legacy_backup


class LegacyBackupTests(unittest.TestCase):
    def test_only_obsolete_sqlite_files_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = root / 'server.sqlite3'
            live.write_bytes(b'live')
            backup = root / 'f3_schema_backup_v7'
            backup.mkdir()
            source = backup / 'source'
            source.mkdir()
            (source / 'migration.py').write_text('source')
            for suffix in ('', '-wal', '-shm', '-journal'):
                (backup / ('server.sqlite3' + suffix)).write_bytes(b'old')
            self.assertEqual(cleanup_legacy_backup(root), 4)
            self.assertEqual(live.read_bytes(), b'live')
            self.assertEqual(list(backup.iterdir()), [source])
            self.assertEqual(cleanup_legacy_backup(root), 0)

    def test_absent_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(cleanup_legacy_backup(Path(tmp)), 0)

    def test_invalid_backup_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup = root / 'f3_schema_backup_v7'
            backup.mkdir()
            (backup / 'server.sqlite3').mkdir()
            (backup / 'server.sqlite3-wal').write_bytes(b'keep')
            with self.assertRaises(OSError):
                cleanup_legacy_backup(root)
            self.assertTrue((backup / 'server.sqlite3-wal').exists())
