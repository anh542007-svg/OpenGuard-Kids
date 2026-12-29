"""Tests for Bug #12: child-reported app hashes, PE OriginalFilename detection, and dashboard UI."""
import base64
from collections import deque
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.engine import URL

from agent.app_scan import (
    extract_original_filename,
    is_renamed_executable,
    normalize_original_filename,
    should_catalog_app,
)
from agent.runtime import Cache, Runtime
import server.app as server_app
import server.common as server_common
import server.db as server_db
import server.family as server_family
from server.privacy import cipher, seal


def _fake_request(sid="parent-sid"):
    return SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        cookies={"ogk_sid": sid},
        url=SimpleNamespace(path="/"),
    )


class AppScanMetadataTests(unittest.TestCase):
    def test_normalize_original_filename_and_rename_detection(self):
        self.assertEqual(normalize_original_filename("NOTEPAD.EXE.MUI"), "notepad.exe")
        self.assertEqual(normalize_original_filename("Cmd.Exe.MUI\x00 "), "cmd.exe")
        self.assertEqual(normalize_original_filename(r"C:\Temp\LocalSend.exe"), "localsend.exe")
        self.assertEqual(normalize_original_filename("not a binary"), "")
        self.assertFalse(is_renamed_executable("notepad.exe", "NOTEPAD.EXE.MUI"))
        self.assertTrue(is_renamed_executable("calc_fake.exe", "LocalSend_App.exe"))
        self.assertFalse(is_renamed_executable("tool.exe", ""))

    def test_should_catalog_app_filters_shell_hosts(self):
        self.assertFalse(should_catalog_app("explorer.exe"))
        self.assertFalse(should_catalog_app("ApplicationFrameHost.exe"))
        self.assertFalse(should_catalog_app(r"C:\apps\game.exe"))
        self.assertTrue(should_catalog_app("LocalSend_App.exe"))

    @unittest.skipUnless(os.name == "nt", "Windows PE VersionInfo test")
    def test_extract_original_filename_on_windows_notepad(self):
        notepad = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "notepad.exe"
        if not notepad.exists():
            self.skipTest("notepad.exe not found")
        st = notepad.stat()
        orig = extract_original_filename(str(notepad), st.st_size, st.st_mtime_ns)
        self.assertEqual(orig, "notepad.exe")
        self.assertFalse(is_renamed_executable("notepad.exe", orig))


class RuntimeSeenAppsTests(unittest.TestCase):
    def _make_runtime(self, cache_path):
        core = Runtime.__new__(Runtime)
        core.lock = threading.RLock()
        core.stop = threading.Event()
        core.wake_sync = threading.Event()
        core.cache = Cache(cache_path)
        core.policy = {"version": 1, "child_id": 1, "rules": {"weekday_minutes": 90, "weekend_minutes": 120, "blocked_apps": [], "allowed_apps": []}}
        core.state = {"used": 0, "bonus": 0}
        core.anchor = int(time.time())
        core.base = time.monotonic()
        core.uncertain_boot = False
        core.last_sync = core.anchor
        core.last_ui = time.monotonic()
        core.active = True
        core.idle = 0
        core.left = 3600
        core.reason = ""
        core.online = True
        core.messages = deque(maxlen=15)
        core.listeners = []
        core.system_listeners = []
        core.port = 1053
        core.identity = {"device_id": "dev-12345678", "access_token": "tok"}
        core.seen_apps = {}
        core.last_app_wake = 0.0
        core.stamp = lambda: float(core.anchor)
        return core

    def test_pulse_buffers_valid_apps_and_sync_clears_dirty(self):
        sha = "a" * 64
        with tempfile.TemporaryDirectory() as tmp:
            core = self._make_runtime(Path(tmp) / "cache.db")
            try:
                core.pulse({
                    "active": True,
                    "idle": 1,
                    "foreground": "fake_calc.exe",
                    "seen_apps": [
                        {"name": "Fake_Calc.exe", "sha256": sha, "original_name": "localsend_app.exe"},
                        {"name": r"C:\bad\path.exe", "sha256": sha, "original_name": ""},
                        {"name": "badhash.exe", "sha256": "xyz", "original_name": ""},
                        {"name": "bad_orig.exe", "sha256": sha, "original_name": "https://evil.test"},
                    ],
                })
                self.assertEqual(list(core.seen_apps.keys()), [f"fake_calc.exe|{sha}"])
                entry = core.seen_apps[f"fake_calc.exe|{sha}"]
                self.assertTrue(entry["dirty"])
                self.assertEqual(entry["original_name"], "localsend_app.exe")
                self.assertTrue(core.wake_sync.is_set())

                sent = []
                core.request = lambda path, body=None: sent.append((path, body)) or {"ok": True}
                core.sync_seen_apps()
                self.assertEqual(len(sent), 1)
                self.assertEqual(sent[0][0], "/device/apps")
                self.assertEqual(sent[0][1]["apps"][0]["name"], "fake_calc.exe")
                self.assertEqual(sent[0][1]["apps"][0]["original_name"], "localsend_app.exe")
                self.assertFalse(core.seen_apps[f"fake_calc.exe|{sha}"]["dirty"])

                # 404 from an older server must not crash sync loop
                core.seen_apps[f"fake_calc.exe|{sha}"]["dirty"] = True
                def raise_404(path, body=None):
                    raise ValueError("HTTP 404: Not Found")
                core.request = raise_404
                core.sync_seen_apps()
                self.assertTrue(core.seen_apps[f"fake_calc.exe|{sha}"]["dirty"])

                # Pruning removes entries older than cutoff
                core.seen_apps[f"fake_calc.exe|{sha}"]["seen_at"] = 100
                core._prune_seen_apps(200)
                self.assertEqual(core.seen_apps, {})
            finally:
                core.cache.db.close()


class ServerDeviceAppsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        key = base64.b64encode(os.urandom(32)).decode()
        self.env_patch = patch.dict(os.environ, {"OGK_DATA": tmp.name, "OGK_DATA_KEY": key})
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        cipher.cache_clear()
        self.addCleanup(cipher.cache_clear)

        self.engine = create_engine(
            URL.create("sqlite", database=str(self.data / "server.sqlite3")),
            connect_args={"timeout": 15, "check_same_thread": False},
        )
        self.addCleanup(self.engine.dispose)

        from sqlalchemy import event
        event.listen(self.engine, "connect", server_db.configure)

        for mod in (server_db, server_app, server_family, server_common):
            p = patch.object(mod, "engine", self.engine)
            p.start()
            self.addCleanup(p.stop)
        p_data = patch.object(server_db, "DATA", self.data)
        p_data.start()
        self.addCleanup(p_data.stop)

        server_db.setup("TestParentPass123!")
        self.stamp = server_common.now()
        with self.engine.begin() as db:
            # Verify user_version stays 8 and event_log stays 7 columns
            self.assertEqual(db.exec_driver_sql("PRAGMA user_version").scalar_one(), 8)
            cols = [r[1] for r in db.exec_driver_sql("PRAGMA table_info(event_log)")]
            self.assertEqual(cols, ["ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"])

            # Create session for parent 1, plus device d1 for parent 1 child 1
            db.exec_driver_sql(
                "INSERT INTO session(id_hash,parent_id,csrf,expires) VALUES(?,?,?,?)",
                (server_common.digest("parent-sid"), 1, "csrf-1", self.stamp + 3600),
            )
            db.exec_driver_sql(
                "INSERT INTO device(id,child_id,fingerprint_hash,access_hash,access_until,refresh_hash,refresh_until) VALUES(?,?,?,?,?,?,?)",
                ("dev11111-aaaa", 1, "f1", server_common.digest("tok-1"), self.stamp + 3600, server_common.digest("ref-1"), self.stamp + 86400),
            )
            # Second parent/child/device to verify isolation
            db.exec_driver_sql(
                "INSERT INTO parent(id,login,salt,verifier) VALUES(2,'other','00','11')"
            )
            db.exec_driver_sql(
                "INSERT INTO child(id,parent_id,alias,policy) VALUES(2,2,?,?)",
                (seal("Be Khac", "alias"), json.dumps(server_db.default_policy())),
            )
            db.exec_driver_sql(
                "INSERT INTO session(id_hash,parent_id,csrf,expires) VALUES(?,?,?,?)",
                (server_common.digest("other-sid"), 2, "csrf-2", self.stamp + 3600),
            )
            db.exec_driver_sql(
                "INSERT INTO device(id,child_id,fingerprint_hash,access_hash,access_until,refresh_hash,refresh_until) VALUES(?,?,?,?,?,?,?)",
                ("dev22222-bbbb", 2, "f2", server_common.digest("tok-2"), self.stamp + 3600, server_common.digest("ref-2"), self.stamp + 86400),
            )

    def test_device_apps_upsert_validation_dashboard_and_lifecycle(self):
        sha1 = "1" * 64
        sha2 = "2" * 64
        sha3 = "3" * 64
        res = server_app.device_apps(
            server_app.SeenAppsBatch(apps=[
                server_app.SeenApp(name="LocalSend_App.exe", sha256=sha1, original_name="localsend_app.exe", seen_at=self.stamp - 10),
                server_app.SeenApp(name="game_hoc_bai.exe", sha256=sha2, original_name="localsend_app.exe", seen_at=self.stamp),
                server_app.SeenApp(name="expired_old.exe", sha256=sha3, original_name="", seen_at=self.stamp - 95 * 86400),
            ]),
            authorization="Bearer tok-1",
        )
        self.assertEqual(res, {"ok": True, "stored": 2})

        # Other device reports a third hash that must NOT leak to parent 1's dashboard
        server_app.device_apps(
            server_app.SeenAppsBatch(apps=[
                server_app.SeenApp(name="other_parent.exe", sha256=sha3, original_name="", seen_at=self.stamp),
            ]),
            authorization="Bearer tok-2",
        )

        # Reject private extra fields and path/URL subjects
        with self.assertRaises(ValidationError):
            server_app.SeenApp(name="app.exe", sha256=sha1, path=r"C:\secret\app.exe", seen_at=self.stamp)
        with self.assertRaises(HTTPException) as ctx:
            server_app.device_apps(
                server_app.SeenAppsBatch(apps=[
                    server_app.SeenApp(name=r"C:\bad.exe", sha256=sha1, original_name="", seen_at=self.stamp),
                ]),
                authorization="Bearer tok-1",
            )
        self.assertEqual(ctx.exception.status_code, 422)

        with self.engine.connect() as db:
            # event_log remains untouched by /device/apps
            self.assertEqual(db.exec_driver_sql("SELECT COUNT(*) FROM event_log").scalar_one(), 0)
            rows = db.exec_driver_sql(
                "SELECT exe_name, sha256, original_name, renamed FROM device_app WHERE device_id=? ORDER BY exe_name",
                ("dev11111-aaaa",),
            ).all()
            self.assertEqual(rows, [
                ("game_hoc_bai.exe", sha2, "localsend_app.exe", 1),
                ("localsend_app.exe", sha1, "localsend_app.exe", 0),
            ])
            html_p1 = server_app.panel(db, {"parent_id": 1, "csrf": "csrf-1", "role": "parent"}).body.decode("utf-8")
            self.assertIn("Ứng dụng đã thấy trên máy trẻ", html_p1)
            self.assertIn("game_hoc_bai.exe", html_p1)
            self.assertIn("Nghi đổi tên", html_p1)
            self.assertIn("localsend_app.exe", html_p1)
            self.assertIn(sha2, html_p1)
            self.assertNotIn("other_parent.exe", html_p1)

        # Retention cleanup deletes entries > 90 days old
        with self.engine.begin() as db:
            db.exec_driver_sql(
                "UPDATE device_app SET last_seen=? WHERE device_id=? AND exe_name=?",
                (self.stamp - 91 * 86400, "dev11111-aaaa", "localsend_app.exe"),
            )
        server_family.cleanup()
        with self.engine.connect() as db:
            remaining = db.exec_driver_sql("SELECT exe_name FROM device_app WHERE device_id=?", ("dev11111-aaaa",)).scalars().all()
            self.assertEqual(remaining, ["game_hoc_bai.exe"])

        # Revoke deletes device_app rows for revoked device, leaving parent 2 intact
        server_family.revoke_device(_fake_request("parent-sid"), 1, "dev11111-aaaa", csrf="csrf-1", confirm="dev11111")
        with self.engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("SELECT COUNT(*) FROM device_app WHERE device_id=?", ("dev11111-aaaa",)).scalar_one(), 0)
            self.assertEqual(db.exec_driver_sql("SELECT COUNT(*) FROM device_app WHERE device_id=?", ("dev22222-bbbb",)).scalar_one(), 1)

        # Profile erase cascades cleanly with zero foreign key errors
        server_family.erase(_fake_request("other-sid"), 2, csrf="csrf-2", confirm="Be Khac")
        with self.engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("SELECT COUNT(*) FROM device_app").scalar_one(), 0)
            self.assertEqual(db.exec_driver_sql("PRAGMA foreign_key_check").all(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
