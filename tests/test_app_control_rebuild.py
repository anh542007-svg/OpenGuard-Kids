"""Comprehensive tests for the rebuilt App Control UI, activity group hashing, and agent/server bug fixes."""
import base64
from collections import deque
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.error
import urllib.parse
import urllib.request

from fastapi import HTTPException
from fastapi.exceptions import RequestValidationError
from sqlalchemy import create_engine
from sqlalchemy.engine import URL

from agent import tray
from agent.app_scan import candidate_pids, should_catalog_app
from agent.engine import tick
from agent.groups import group_blocked_hashes, group_status
from agent.runtime import Cache, Runtime
import server.app as server_app
import server.common as server_common
import server.db as server_db
import server.family as server_family
from server.privacy import cipher, seal


ROOT = Path(__file__).resolve().parents[1]


def _make_request(path="/agent-config", accept="text/html", host="127.0.0.1", sid="parent-sid"):
    headers = {"accept": accept} if accept else {}
    return SimpleNamespace(
        client=SimpleNamespace(host=host),
        cookies={"ogk_sid": sid},
        headers=headers,
        url=SimpleNamespace(path=path),
    )


class _FakeProc:
    def __init__(self, pid, name, exe_path):
        self.pid = pid
        self._name = name
        self._exe = exe_path
        self.terminated = False

    def name(self):
        return self._name

    def exe(self):
        return self._exe

    def terminate(self):
        self.terminated = True


class ServerAppControlTests(unittest.TestCase):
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
            db.exec_driver_sql(
                "INSERT INTO session(id_hash,parent_id,csrf,expires) VALUES(?,?,?,?)",
                (server_common.digest("parent-sid"), 1, "csrf-1", self.stamp + 3600),
            )
            db.exec_driver_sql(
                "INSERT INTO device(id,child_id,fingerprint_hash,access_hash,access_until,refresh_hash,refresh_until) VALUES(?,?,?,?,?,?,?)",
                ("dev11111-aaaa", 1, "f1", server_common.digest("tok-1"), self.stamp + 3600, server_common.digest("ref-1"), self.stamp + 86400),
            )

    def test_agent_config_accepts_blank_group_minutes_and_hashes(self):
        sha_study = "a" * 64
        sha_game = "b" * 64
        sha_block = "c" * 64
        req = _make_request()
        resp = server_app.agent_config(
            req,
            csrf="csrf-1",
            child_id=1,
            weekdays=90,
            weekends=120,
            domains="",
            apps=f"notepad++.exe {sha_block}\n\n",
            slots="",
            app_mode="deny",
            replace_lists=True,
            permitted="",
            web_mode=None,
            base_version=None,
            group_form=True,
            study_apps=f"Code.exe {sha_study}, docs.exe",
            study_minutes="",
            games_apps=f"MyGame.exe {sha_game}\n",
            games_minutes="45",
            proxy_enabled=None,
            proxy_paths=None,
        )
        self.assertEqual(resp.status_code, 303)
        with self.engine.connect() as db:
            rules = json.loads(db.exec_driver_sql("SELECT policy FROM child WHERE id=1").scalar_one())
            self.assertEqual(rules["blocked_apps"], [["notepad++.exe", sha_block]])
            self.assertEqual(
                rules["activity_groups"]["study"],
                {"apps": ["code.exe", "docs.exe"], "hashes": [["code.exe", sha_study]], "minutes": None},
            )
            self.assertEqual(
                rules["activity_groups"]["games"],
                {"apps": ["mygame.exe"], "hashes": [["mygame.exe", sha_game]], "minutes": 45},
            )

            # Conflict by SHA-256 even with a different filename
            with self.assertRaises(HTTPException) as ctx:
                server_app.agent_config(
                    req,
                    csrf="csrf-1",
                    child_id=1,
                    weekdays=90,
                    weekends=120,
                    domains="",
                    apps="",
                    slots="",
                    app_mode="deny",
                    replace_lists=False,
                    permitted="",
                    web_mode=None,
                    base_version=None,
                    group_form=True,
                    study_apps=f"renamed_study.exe {sha_study}",
                    study_minutes="",
                    games_apps=f"renamed_game.exe {sha_study}",
                    games_minutes="30",
                    proxy_enabled=None,
                    proxy_paths=None,
                )
            self.assertEqual(ctx.exception.status_code, 422)

            # Invalid minutes -> clean 422 HTTPException
            with self.assertRaises(HTTPException) as ctx_min:
                server_app.agent_config(
                    req,
                    csrf="csrf-1",
                    child_id=1,
                    weekdays=90,
                    weekends=120,
                    domains="",
                    apps="",
                    slots="",
                    app_mode="deny",
                    replace_lists=False,
                    permitted="",
                    web_mode=None,
                    base_version=None,
                    group_form=True,
                    study_apps="notepad.exe",
                    study_minutes="9999",
                    games_apps="",
                    games_minutes="",
                    proxy_enabled=None,
                    proxy_paths=None,
                )
            self.assertEqual(ctx_min.exception.status_code, 422)

    def test_error_handlers_render_inline_css_html_and_json_api(self):
        html_req = _make_request(path="/agent-config", accept="text/html,application/xhtml+xml")
        res = server_app.http_error_page(html_req, HTTPException(422, "Lỗi thử nghiệm"))
        body = res.body.decode("utf-8")
        self.assertEqual(res.status_code, 422)
        self.assertNotIn("/theme.css", body)
        self.assertIn("<style>", body)
        self.assertIn("Lỗi thử nghiệm", body)

        val_exc = RequestValidationError([{"loc": ("body", "weekdays"), "msg": "bad int", "type": "int_parsing"}])
        vres = server_app.validation_error_page(html_req, val_exc)
        vbody = vres.body.decode("utf-8")
        self.assertEqual(vres.status_code, 422)
        self.assertIn("Hạn mức ngày thường", vbody)
        self.assertIn("Quay lại", vbody)

        api_req = _make_request(path="/device/apps", accept="application/json")
        jres = server_app.http_error_page(api_req, HTTPException(422, "JSON detail"))
        self.assertEqual(json.loads(jres.body.decode("utf-8")), {"detail": "JSON detail"})

    def test_events_accept_plus_paren_apps_and_overquota_plus15(self):
        with self.engine.begin() as db:
            db.exec_driver_sql("INSERT INTO pending(id,device_id,action,stamp) VALUES(?,?,?,?)", ("cmd-1", "dev11111-aaaa", "plus15", self.stamp))
            db.exec_driver_sql("INSERT INTO audit(at,parent_id,child_id,action,ip,command_ref) VALUES(?,?,?,?,?,?)", (self.stamp, 1, 1, "command", seal("127.0.0.1", "ip"), "cmd-1"))
        batch = server_app.Batch(
            effects={"cmd-1": server_app.Effect(before=0, after=37)},
            ack=["cmd-1"],
            events=[
                {"key": "ev-1", "type": "blocked_app", "subject": "notepad++.exe", "duration_sec": 0, "ts": self.stamp, "policy_id": 1},
                {"key": "ev-2", "type": "app_stop", "subject": "setup (1).exe", "duration_sec": 12, "ts": self.stamp, "policy_id": 1},
            ],
        )
        res = server_app.receive(batch, authorization="Bearer tok-1")
        self.assertEqual(res, {"ok": True})
        with self.engine.connect() as db:
            old_v, new_v = db.exec_driver_sql("SELECT old_value, new_value FROM audit WHERE command_ref='cmd-1'").fetchone()
            self.assertEqual((old_v, new_v), ("Thưởng 0 phút", "Thưởng 37 phút"))
            subjects = db.exec_driver_sql("SELECT subject FROM event_log ORDER BY subject").scalars().all()
            self.assertEqual(subjects, ["notepad++.exe", "setup (1).exe"])

    def test_rendered_panel_ui_and_js_syntax(self):
        sha_seen = "d" * 64
        sha_study = "e" * 64
        with self.engine.begin() as db:
            rules = json.loads(db.exec_driver_sql("SELECT policy FROM child WHERE id=1").scalar_one())
            rules["activity_groups"] = {
                "study": {"apps": ["code.exe"], "hashes": [["code.exe", sha_study]], "minutes": 60}
            }
            db.exec_driver_sql("UPDATE child SET policy=? WHERE id=1", (json.dumps(rules),))
            db.exec_driver_sql(
                "INSERT INTO device_app(device_id,exe_name,sha256,original_name,renamed,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)",
                ("dev11111-aaaa", "fake_calc.exe", sha_seen, "localsend_app.exe", 1, self.stamp - 10, self.stamp),
            )
        with self.engine.connect() as db:
            html_out = server_app.panel(db, {"parent_id": 1, "csrf": "csrf-1", "role": "parent"}).body.decode("utf-8")

        for marker in (
            "Ứng dụng đã thấy trên máy trẻ",
            "fake_calc.exe",
            "Nghi đổi tên",
            "localsend_app.exe",
            sha_seen,
            f"code.exe {sha_study}",
            "group-hash-file",
            "seen-app-group",
            "seen-search",
            "filter-chip",
            "preset-btn",
        ):
            self.assertIn(marker, html_out)

        if shutil.which("node"):
            scripts = re.findall(r"<script>(.*?)</script>", html_out, re.S)
            self.assertTrue(scripts)
            with tempfile.TemporaryDirectory() as tmp:
                js_path = Path(tmp) / "panel_check.js"
                js_path.write_text("\n".join(scripts), encoding="utf-8")
                subprocess.run(["node", "--check", str(js_path)], check=True)


class AgentGroupAndEnforcementTests(unittest.TestCase):
    def test_group_hash_counting_and_blocking(self):
        sha_game = "f" * 64
        rules = {
            "weekday_minutes": 90,
            "weekend_minutes": 120,
            "allowed_slots": [[True] * 48 for _ in range(7)],
            "activity_groups": {
                "games": {"apps": ["trochoi.exe"], "hashes": [["trochoi.exe", sha_game]], "minutes": 1},
                "study": {"apps": ["legacy_notes.exe"], "minutes": None},
            },
        }
        state = {"day": "2026-12-09", "used": 0.0, "bonus": 0, "warned": [], "grace": 0.0, "group_used": {}}
        # Renamed executable ("baitap.exe") matching game SHA-256 must count toward games
        for i in range(60):
            tick(state, rules, 1796749200 + i, 1, True, 0, "baitap.exe", foreground_hash=sha_game)
        # Legacy name-only study app still counts without hash
        tick(state, rules, 1796749265, 5, True, 0, "legacy_notes.exe", foreground_hash="")

        self.assertEqual(state["group_used"]["games"], 60)
        self.assertEqual(state["group_used"]["study"], 5)
        self.assertEqual(group_status(state, rules)[1], {"trochoi.exe": "Trò chơi"})
        self.assertEqual(group_blocked_hashes(state, rules), {sha_game: "Trò chơi"})

        # Verify Runtime.pulse passes foreground_hash and outputs blocked_group_hashes
        with tempfile.TemporaryDirectory() as tmp:
            core = Runtime.__new__(Runtime)
            core.lock = threading.RLock()
            core.stop = threading.Event()
            core.wake_sync = threading.Event()
            core.cache = Cache(Path(tmp) / "cache.db")
            try:
                core.policy = {"version": 2, "child_id": 1, "rules": rules}
                core.state = state
                core.anchor = 1796749265.0
                core.base = time.monotonic()
                core.uncertain_boot = False
                core.last_sync = core.anchor
                core.last_ui = time.monotonic()
                core.left = 3600
                core.reason = ""
                core.online = True
                core.messages = deque(maxlen=15)
                core.listeners = []
                core.system_listeners = []
                core.port = 1053
                core.identity = {"device_id": "dev-12345678"}
                core.seen_apps = {}
                core.last_app_wake = 0.0
                core.stamp = lambda: float(core.anchor)

                view = core.pulse({
                    "active": True,
                    "idle": 0,
                    "foreground": "baitap.exe",
                    "foreground_hash": sha_game.upper(),
                })
                self.assertEqual(core.foreground_hash, sha_game)
                self.assertEqual(view["blocked_group_hashes"], {sha_game: "Trò chơi"})
            finally:
                core.cache.db.close()

    def test_enforce_apps_windir_group_renamed_group_multiproc_and_agent_exempt(self):
        with tempfile.TemporaryDirectory() as tmp:
            app1 = Path(tmp) / "baitap.exe"
            app1.write_bytes(b"renamed-game-v1")
            st1 = app1.stat()
            fp1 = tray.executable_hash(str(app1), st1.st_size, st1.st_mtime_ns)

            win_dir = Path(os.environ.get("WINDIR", r"C:\Windows"))
            fake_notepad_path = str(win_dir / "System32" / "notepad.exe")
            p_notepad = _FakeProc(1001, "notepad.exe", fake_notepad_path)
            p_renamed1 = _FakeProc(1002, "baitap.exe", str(app1))
            p_renamed2 = _FakeProc(1003, "baitap.exe", str(app1))
            p_agent = _FakeProc(1004, "OGKAgent.exe", str(Path(tmp) / "OGKAgent.exe"))
            procs = {1001: p_notepad, 1002: p_renamed1, 1003: p_renamed2, 1004: p_agent}

            def fake_enum(cb, _):
                for pid in (1002, 1003, 1004):
                    cb(pid, None)

            fake_gw = SimpleNamespace(GetWindowThreadProcessId=lambda hwnd: (1, hwnd))
            real_stat = os.stat

            def fake_stat(path):
                if path == fake_notepad_path:
                    return st1
                return real_stat(path)

            def fake_hash(path, size, mtime):
                if path == fake_notepad_path:
                    return "9" * 64
                return fp1

            with patch.object(tray, "active_console_pid", return_value=True), patch.dict("sys.modules", {"win32process": fake_gw}), \
                 patch.object(tray.win32gui, "IsWindowVisible", return_value=True), \
                 patch.object(tray.win32gui, "EnumWindows", fake_enum), \
                 patch.object(tray.psutil, "process_iter", return_value=[SimpleNamespace(pid=1001, info={"name": "notepad.exe"})]), \
                 patch.object(tray.psutil, "Process", side_effect=lambda pid: procs[pid]), \
                 patch.object(tray.os, "stat", fake_stat), \
                 patch.object(tray, "executable_hash", fake_hash):

                # 1. WINDIR notepad.exe is closed when in blocked_groups
                details_win = {}
                killed_win = tray.enforce_apps([], [], {"notepad.exe": "Trò chơi"}, details=details_win)
                self.assertEqual(killed_win, "notepad.exe")
                self.assertTrue(p_notepad.terminated)
                self.assertEqual(details_win["group"], "Trò chơi")
                self.assertFalse(p_agent.terminated)

                # 2. Multi-process renamed group app terminates both PIDs and preserves group reason
                details_ren = {}
                killed_ren = tray.enforce_apps([], [], {}, blocked_group_hashes={fp1: "Trò chơi"}, details=details_ren)
                self.assertEqual(killed_ren, "baitap.exe")
                self.assertTrue(p_renamed1.terminated)
                self.assertTrue(p_renamed2.terminated)
                self.assertEqual(details_ren, {"app": "baitap.exe", "group": "Trò chơi", "reason": "group"})
                self.assertFalse(p_agent.terminated)

        self.assertFalse(should_catalog_app("OGKAgent.exe"))
        self.assertFalse(should_catalog_app("OGKService.exe"))
        self.assertEqual(
            candidate_pids({1}, [], [(20, "game.exe"), (21, "svchost.exe")], extra_names={"game.exe"}),
            {1, 20},
        )


class HttpAppControlIntegrationTests(unittest.TestCase):
    import test_step2 as _step2

    setUp = _step2.LabFlow.setUp
    stop = staticmethod(_step2.LabFlow.stop)
    web = _step2.LabFlow.web
    value = _step2.LabFlow.value
    login = _step2.LabFlow.login
    pair = _step2.LabFlow.pair
    family = _step2.LabFlow.family

    def test_real_uvicorn_html_form_empty_minutes_hashes_and_validation_error(self):
        from agent.probe import verify

        csrf, dev, *_ = self.family()
        sha_s = "a" * 64
        sha_g = "b" * 64
        sha_b = "c" * 64

        # Submitting empty study_minutes & games_minutes from HTML form must succeed (no 422 JSON!)
        body = urllib.parse.urlencode({
            "csrf": csrf,
            "child_id": "1",
            "weekdays": "90",
            "weekends": "120",
            "replace_lists": "true",
            "app_mode": "deny",
            "apps": f"notepad++.exe {sha_b}",
            "group_form": "true",
            "study_apps": f"code.exe {sha_s}",
            "study_minutes": "",
            "games_apps": f"game.exe {sha_g}",
            "games_minutes": "",
        }).encode()
        req = urllib.request.Request(
            self.url + "/agent-config",
            data=body,
            headers={"Accept": "text/html,application/xhtml+xml"},
        )
        with self.browser.open(req, timeout=5) as resp:
            panel_html = resp.read().decode("utf-8")
        self.assertIn("Chặn / Chỉ cho phép ứng dụng", panel_html)
        self.assertIn(f"code.exe {sha_s}", panel_html)

        rules = verify(self.client.request("/policy", token=dev["access_token"]), dev)["rules"]
        self.assertEqual(rules["blocked_apps"], [["notepad++.exe", sha_b]])
        self.assertEqual(
            rules["activity_groups"]["study"],
            {"apps": ["code.exe"], "hashes": [["code.exe", sha_s]], "minutes": None},
        )
        self.assertEqual(
            rules["activity_groups"]["games"],
            {"apps": ["game.exe"], "hashes": [["game.exe", sha_g]], "minutes": None},
        )

        # Invalid form number with Accept: text/html must render styled HTML error card (not JSON or broken /theme.css)
        bad_body = urllib.parse.urlencode({
            "csrf": csrf,
            "child_id": "1",
            "weekdays": "abc",
            "weekends": "120",
        }).encode()
        bad_req = urllib.request.Request(
            self.url + "/agent-config",
            data=bad_body,
            headers={"Accept": "text/html,application/xhtml+xml"},
        )
        with self.assertRaises(urllib.error.HTTPError) as err:
            self.browser.open(bad_req, timeout=5)
        self.assertEqual(err.exception.code, 422)
        err_html = err.exception.read().decode("utf-8")
        self.assertIn("<style>", err_html)
        self.assertNotIn("/theme.css", err_html)
        self.assertIn("Hạn mức ngày thường", err_html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
