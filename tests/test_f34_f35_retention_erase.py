"""End-to-end tests for F3.4-F3.5: SQLite v7 upgrade, backup purge, 90-day retention, and Service/Tray wipe."""
import base64
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL

from agent import erase, service, tray
from agent.probe import LabClient, verify
from agent.runtime import Cache, Runtime, protect, unprotect
import server.app as server_app
import server.common as server_common
import server.db as server_db
import server.family as server_family
from server.privacy import cipher, seal


ROOT = Path(__file__).resolve().parents[1]


def _fake_parent_request(sid="parent-sid"):
    return SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        cookies={"ogk_sid": sid},
        headers={"accept": "text/html"},
        url=SimpleNamespace(path="/"),
    )


class RetentionBackupAndLocalWipeTests(unittest.TestCase):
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

        self.db_path = self.data / "server.sqlite3"
        self.engine = create_engine(
            URL.create("sqlite", database=str(self.db_path)),
            connect_args={"timeout": 15, "check_same_thread": False},
        )
        self.addCleanup(self.engine.dispose)
        event.listen(self.engine, "connect", server_db.configure)

        for mod in (server_db, server_app, server_family, server_common):
            p = patch.object(mod, "engine", self.engine)
            p.start()
            self.addCleanup(p.stop)
        p_data = patch.object(server_db, "DATA", self.data)
        p_data.start()
        self.addCleanup(p_data.stop)

    def test_v7_upgrade_backup_purge_retention_and_erase(self):
        now_ts = int(time.time())
        old_ts = now_ts - 91 * 86400
        fresh_ts = now_ts - 60

        # Build a genuine v7 database before 008_event_schema.sql
        with closing(sqlite3.connect(self.db_path)) as raw, raw:
            for name in ("001_initial.sql", "002_agent.sql", "003_family.sql", "005_tasks.sql", "006_two_factor.sql"):
                raw.executescript((ROOT / "server/migrations" / name).read_text())
            raw.executescript(
                "ALTER TABLE parent ADD COLUMN role TEXT NOT NULL DEFAULT 'parent';"
                "ALTER TABLE audit ADD COLUMN command_ref TEXT;"
                "CREATE UNIQUE INDEX audit_command ON audit(command_ref) WHERE command_ref IS NOT NULL;"
                "PRAGMA user_version=7;"
            )
            raw.execute(
                "INSERT INTO parent(id,login,salt,verifier) VALUES(1,'phuhuynh','00','11')"
            )
            raw.execute(
                "INSERT INTO child(id,parent_id,alias,policy,version) VALUES(1,1,?,?,1)",
                (seal("Be Test", "alias"), json.dumps(server_db.default_policy())),
            )
            raw.execute(
                "INSERT INTO device(id,child_id,fingerprint_hash,access_hash,access_until,refresh_hash,refresh_until) VALUES(?,?,?,?,?,?,?)",
                ("dev-v7", 1, "fp", server_common.digest("tok"), now_ts + 3600, server_common.digest("ref"), now_ts + 86400),
            )
            raw.execute(
                "INSERT INTO event_log VALUES(?,?,?,?,?,?,?,?)",
                ("dev-v7", "ev-old", 1, "app_stop", "old.exe", 10, old_ts, 1),
            )
            raw.execute(
                "INSERT INTO event_log VALUES(?,?,?,?,?,?,?,?)",
                ("dev-v7", "ev-drift-old", 1, "clock_drift", "", 0, old_ts, 1),
            )
            raw.execute(
                "INSERT INTO event_log VALUES(?,?,?,?,?,?,?,?)",
                ("dev-v7", "ev-fresh", 1, "app_stop", "fresh.exe", 20, fresh_ts, 1),
            )
            for ts_val, act in ((old_ts, "old_act"), (fresh_ts, "fresh_act")):
                raw.execute(
                    "INSERT INTO audit(at,parent_id,child_id,action,ip) VALUES(?,?,?,?,?)",
                    (ts_val, 1, 1, act, seal("127.0.0.1", "ip")),
                )

        # Run v7 -> v8 upgrade
        server_db.setup()
        with self.engine.begin() as db:
            self.assertEqual(db.exec_driver_sql("PRAGMA user_version").scalar_one(), 8)
            cols = [r[1] for r in db.exec_driver_sql("PRAGMA table_info(event_log)")]
            self.assertEqual(cols, ["ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"])
            db.exec_driver_sql(
                "INSERT INTO session(id_hash,parent_id,csrf,expires) VALUES(?,?,?,?)",
                (server_common.digest("parent-sid"), 1, "csrf-1", now_ts + 3600),
            )
            db.exec_driver_sql("INSERT INTO wipe_receipt VALUES('old-sec',1,?)", (old_ts,))
            db.exec_driver_sql("INSERT INTO wipe_receipt VALUES('fresh-sec',1,?)", (fresh_ts,))
            db.exec_driver_sql("INSERT INTO throttle VALUES('old-bucket',?,5)", (old_ts,))
            db.exec_driver_sql("INSERT INTO throttle VALUES('fresh-bucket',?,2)", (fresh_ts,))

        # Create backup files in DATA alongside active files
        v7_bak = self.data / "server.sqlite3.v7.bak"
        v7_wal = self.data / "server.sqlite3.v7.bak-wal"
        expired_bak = self.data / "server.sqlite3.20250101.bak"
        recent_bak = self.data / "server.sqlite3.recent.bak"
        cert_file = self.data / "localhost.pem"
        dpapi_file = self.data / "privacy.dpapi"
        for p in (v7_bak, v7_wal, expired_bak, recent_bak, cert_file, dpapi_file):
            p.write_bytes(b"synthetic")
        os.utime(expired_bak, (old_ts, old_ts))

        server_family.cleanup()

        # Verify v7 & expired backups purged, active & non-v7 recent intact
        self.assertFalse(v7_bak.exists())
        self.assertFalse(v7_wal.exists())
        self.assertFalse(expired_bak.exists())
        self.assertTrue(recent_bak.exists())
        self.assertTrue(self.db_path.exists())
        self.assertTrue(cert_file.exists())
        self.assertTrue(dpapi_file.exists())

        with self.engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("SELECT subject FROM event_log").scalars().all(), ["fresh.exe"])
            self.assertEqual(db.exec_driver_sql("SELECT batch_key FROM event_receipt").scalars().all(), ["ev-fresh"])
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM clock_warning").scalar_one(), 0)
            self.assertEqual(db.exec_driver_sql("SELECT action FROM audit").scalars().all(), ["fresh_act"])
            self.assertEqual(db.exec_driver_sql("SELECT secret_hash FROM wipe_receipt ORDER BY secret_hash").scalars().all(), ["fresh-sec", "old-sec"])
            self.assertEqual(db.exec_driver_sql("SELECT bucket FROM throttle").scalars().all(), ["fresh-bucket"])

        # Parent erase() forces purge of remaining DB backups too
        server_family.erase(_fake_parent_request(), 1, csrf="csrf-1", confirm="Be Test")
        self.assertFalse(recent_bak.exists())
        self.assertTrue(cert_file.exists())
        with self.engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("PRAGMA foreign_key_check").all(), [])
            self.assertEqual(db.exec_driver_sql("PRAGMA quick_check").scalar_one(), "ok")

    def test_service_stops_cleanly_when_unpaired_or_wiped(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            svc = service.Service.__new__(service.Service)
            svc.stop = threading.Event()
            with patch.object(service, "HOME", home):
                # No wipe.bin and no identity.bin -> returns cleanly without starting Runtime or crashing
                svc.SvcDoRun()

    def test_tray_closes_cleanly_when_local_wipe_removed_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            fake_tray = tray.Tray.__new__(tray.Tray)
            fake_tray.directory = home
            fake_tray.token = "tok"
            fake_tray.tray_icon = SimpleNamespace(
                refresh=lambda: True,
                session_disconnected=threading.Event(),
                session_locked=threading.Event(),
            )
            fake_tray.session_id = None
            fake_tray._is_session_connected = lambda: True
            fake_tray.tray_icon_failures = 0
            fake_tray.screen = None
            fake_tray.pending = ""
            fake_tray.pending_apps = {}
            fake_tray.apps_lock = threading.Lock()
            # __new__ bypasses Tray.__init__; initialize its foreground hash state.
            executable = home / "test-app.exe"
            executable.write_bytes(b"OGK test executable")
            st = executable.stat()
            digest = "a" * 64
            fake_tray.fg_hash_cache = {(str(executable), st.st_size, st.st_mtime_ns): digest}
            fake_tray.fg_hash_inflight = set()
            fake_tray.fg_hash_lock = threading.Lock()
            fake_tray.wts_ready = False
            fake_tray.lock_observed = 0.0
            fake_tray.connected = True
            fake_tray.started = time.monotonic()
            fake_tray.progress = {}
            fake_tray.used_label = MagicMock()
            fake_tray.clock = MagicMock()
            fake_tray.status = MagicMock()
            fake_tray.note = MagicMock()
            fake_tray.rest = MagicMock()
            fake_tray.root = MagicMock()
            fake_tray.close = MagicMock()

            fake_conn = MagicMock()
            fake_conn.request.side_effect = ConnectionRefusedError("service stopped after wipe")
            # Exercise the active-foreground path deterministically, without
            # reading the actual desktop or launching a hash worker.
            with patch("http.client.HTTPConnection", return_value=fake_conn), \
                 patch.object(tray, "activity", return_value=(True, 0)), \
                 patch.object(tray.win32gui, "GetForegroundWindow", return_value=123), \
                 patch("win32process.GetWindowThreadProcessId", return_value=(1, 42)), \
                 patch.object(tray, "resolved_window_pid", return_value=42), \
                 patch.object(tray.psutil, "Process", return_value=SimpleNamespace(
                     name=lambda: "test-app.exe", exe=lambda: str(executable))):
                fake_tray.pulse()

            fake_conn.request.assert_called_once()
            payload = json.loads(fake_conn.request.call_args.args[2])
            self.assertEqual(payload["foreground"], "test-app.exe")
            self.assertEqual(payload["foreground_hash"], digest)
            fake_conn.close.assert_called_once()
            fake_tray.rest.assert_called_once_with("")
            fake_tray.status.set.assert_called_once_with("Thiết bị đã ngắt ghép và xóa dữ liệu cục bộ.")
            fake_tray.root.deiconify.assert_called_once()
            fake_tray.root.after.assert_called_once_with(1500, fake_tray.close)


class EndToEndEraseAndWipeFlowTests(unittest.TestCase):
    import test_step2 as _step2

    setUp = _step2.LabFlow.setUp
    stop = staticmethod(_step2.LabFlow.stop)
    web = _step2.LabFlow.web
    value = _step2.LabFlow.value
    login = _step2.LabFlow.login
    pair = _step2.LabFlow.pair
    family = _step2.LabFlow.family

    def test_end_to_end_local_retention_and_service_wipe_ack(self):
        csrf, dev, *_ = self.family()
        with tempfile.TemporaryDirectory() as tmp:
            agent_dir = Path(tmp)
            cert_path = self.data / "localhost.pem"
            agent_dir.joinpath("tls.pem").write_bytes(cert_path.read_bytes())
            agent_dir.joinpath("tray.token").write_text("tray-secret", encoding="utf-8")
            agent_dir.joinpath("identity.bin").write_bytes(protect(dict(dev, server_host="127.0.0.1", server_port=self.port, upstream="1.1.1.1")))

            cache = Cache(agent_dir / "cache.db")
            try:
                now_ts = int(time.time())
                old_ts = now_ts - 91 * 86400
                core = Runtime.__new__(Runtime)
                core.lock = threading.RLock()
                core.stop = threading.Event()
                core.wake_sync = threading.Event()
                core.directory = agent_dir
                core.identity = dict(dev, server_host="127.0.0.1", server_port=self.port)
                core.client = LabClient(agent_dir / "tls.pem", self.port, "127.0.0.1")
                core.cache = cache
                core.policy = verify(core.client.request("/policy", token=dev["access_token"]), dev)
                core.state = {"used": 0, "bonus": 0}
                core.anchor = float(now_ts)
                core.base = time.monotonic()
                core.uncertain_boot = False
                core.last_sync = float(now_ts)
                core.last_ui = time.monotonic()
                core.erasing = False
                core.seen_apps = {
                    "old.exe|" + "1" * 64: {"name": "old.exe", "sha256": "1" * 64, "seen_at": old_ts, "dirty": False},
                    "new.exe|" + "2" * 64: {"name": "new.exe", "sha256": "2" * 64, "seen_at": now_ts - 5, "dirty": False},
                }
                core.stamp = lambda: float(now_ts)

                with core.cache.db:
                    core.cache.db.execute("INSERT INTO queue VALUES(?,?)", ("k-old", json.dumps({"key": "k-old", "ts": old_ts})))
                    core.cache.db.execute("INSERT INTO queue VALUES(?,?)", ("k-new", json.dumps({"key": "k-new", "ts": now_ts - 5})))
                    core._prune_local_cache(now_ts - 90 * 86400)

                remaining_q = core.cache.db.execute("SELECT k FROM queue").fetchall()
                self.assertEqual(remaining_q, [("k-new",)])
                self.assertEqual(list(core.seen_apps.keys()), ["new.exe|" + "2" * 64])

                # Also drop a stale v7 local cache backup
                (agent_dir / "cache.db.v7.bak").write_bytes(b"stale-v7")

                # Parent erases child profile on real server -> triggers online wipe on agent sync
                self.web("/reports/1/erase", csrf=csrf, confirm="Bé Demo")
                with closing(sqlite3.connect(self.data / "server.sqlite3")) as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM wipe_receipt").fetchone()[0], 1)

                core.sync()
                self.assertTrue(core.erasing)
                self.assertTrue(core.stop.is_set())
                self.assertTrue((agent_dir / "wipe.bin").exists())
            finally:
                cache.db.close()

            # Service finishes wipe cleanly and acks server
            with patch("agent.runtime.unprotect", side_effect=unprotect):
                self.assertTrue(erase.finish(agent_dir))
                self.assertFalse(erase.finish(agent_dir))

            for gone in ("cache.db", "cache.db-wal", "cache.db-shm", "cache.db.v7.bak", "identity.bin", "tray.token", "wipe.bin"):
                self.assertFalse((agent_dir / gone).exists(), msg=gone)
            self.assertTrue((agent_dir / "tls.pem").exists())

            with closing(sqlite3.connect(self.data / "server.sqlite3")) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM wipe_receipt").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
