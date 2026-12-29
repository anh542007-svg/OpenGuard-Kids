from contextlib import closing
import http.cookiejar
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from agent.probe import LabClient, verify
from server.db import ROOT


def serve_test_lab(port):
    import uvicorn
    from server.db import DATA, engine

    server = uvicorn.Server(uvicorn.Config(
        "server.app:app", host="127.0.0.1", port=port, log_level="error",
        ssl_keyfile=str(DATA / "tls.key"), ssl_certfile=str(DATA / "localhost.pem"),
        timeout_graceful_shutdown=5,
    ))

    def wait_for_parent():
        # EOF also arrives if the test runner exits unexpectedly.
        sys.stdin.buffer.read(1)
        server.should_exit = True

    threading.Thread(target=wait_for_parent, daemon=True).start()
    try:
        server.run()
    finally:
        engine.dispose()


def remove_test_directory(tmp):
    # Windows may briefly keep a sharing lock after the child exits.
    deadline = time.monotonic() + 3
    while True:
        try:
            tmp.cleanup()
            return
        except PermissionError as exc:
            if getattr(exc, "winerror", None) != 32 or time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


class LabFlow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(remove_test_directory, tmp)
        self.data = Path(tmp.name)
        self.env = dict(os.environ, OGK_DATA_KEY=__import__("base64").b64encode(os.urandom(32)).decode(), PYTHONUTF8="1", OGK_DATA=tmp.name, OGK_TEST_PASSWORD=secrets.token_urlsafe(16))
        init = ("from server.lab import identity; from server.db import setup; import os; "
                "identity(); setup(os.environ['OGK_TEST_PASSWORD']); setup()")
        subprocess.run([sys.executable, "-c", init], cwd=ROOT, env=self.env, check=True, stdout=subprocess.DEVNULL)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.url = f"https://127.0.0.1:{self.port}"
        cert = self.data/"localhost.pem"
        launcher = ("import sys; sys.path.insert(0, 'tests'); "
                    "from test_step2 import serve_test_lab; serve_test_lab(int(sys.argv[1]))")
        process = subprocess.Popen([sys.executable, "-c", launcher, str(self.port)], env=self.env,
                                   cwd=ROOT, stdin=subprocess.PIPE)
        self.addCleanup(self.stop, process)
        self.client = LabClient(cert, self.port)
        self.browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                               urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
        for _ in range(100):
            try:
                self.home = self.web("/")
                break
            except urllib.error.URLError:
                if process.poll() is not None:
                    self.fail("Uvicorn failed to start")
                time.sleep(.1)
        else:
            self.fail("Uvicorn startup timeout")

    @staticmethod
    def stop(process):
        # Signal the serving interpreter, including when a Windows venv launcher is in between.
        process.stdin.close()
        status = process.wait(timeout=20)
        if status:
            raise RuntimeError(f"Test server exited with status {status}")

    def web(self, path, **form):
        body = urllib.parse.urlencode(form).encode() if form else None
        with self.browser.open(self.url+path, data=body, timeout=5) as response:
            return response.read().decode()

    def value(self, page, field):
        return re.search(fr'name="{field}" value="([^"]+)"', page)[1]

    def login(self):
        return self.web("/auth/login", csrf=self.value(self.home, "csrf"), login="phuhuynh",
                        password=self.env["OGK_TEST_PASSWORD"])

    def pair(self, page):
        body = self.web("/pair", csrf=self.value(page, "csrf"), child_id="1", consent="yes")
        return re.search(r"<output>([A-Z0-9]{8})</output>", body)[1]

    def test_signed_policy_heartbeat_rotation_and_logout(self):
        panel = self.login()
        enroll = dict(code=self.pair(panel), fingerprint="0"*64)
        device = self.client.request("/enroll", enroll)
        with self.assertRaisesRegex(ValueError, "400"):
            self.client.request("/enroll", enroll)
        envelope = self.client.request("/policy", token=device["access_token"])
        policy = verify(envelope, device)
        self.assertEqual(policy["version"], 1)
        self.assertEqual([len(day) for day in policy["rules"]["allowed_slots"]], [48]*7)
        envelope["payload"]["version"] = 99
        with self.assertRaises(InvalidSignature):
            verify(envelope, device)
        refresh = dict(device_id=device["device_id"], refresh_token=device["refresh_token"])
        tokens = self.client.request("/auth/refresh", refresh)
        with self.assertRaisesRegex(ValueError, "401"):
            self.client.request("/auth/refresh", refresh)
        with self.assertRaisesRegex(ValueError, "401"):
            self.client.request("/policy", token=device["access_token"])
        beat = self.client.request("/heartbeat", dict(status="online", policy_version=1, used_sec=0),
                                   token=tokens["access_token"])
        self.assertEqual(beat["policy_version"], 1)
        self.assertIn("Đã nhận heartbeat", self.web("/"))
        self.assertIn("Đăng nhập phụ huynh", self.web("/auth/logout", csrf=self.value(panel, "csrf")))

    def test_form_guards(self):
        panel = self.login()
        for csrf, child, status in [("invalid", 1, 403), (self.value(panel, "csrf"), 300, 404)]:
            with self.assertRaises(urllib.error.HTTPError) as err:
                self.web("/pair", child_id=child, csrf=csrf, consent="yes")
            self.assertEqual(err.exception.code, status)

    def test_probe_entrypoint(self):
        code = self.pair(self.login())
        script = f"from agent.probe import main; main(port={self.port})"
        result = subprocess.run([sys.executable, "-c", script], input=code+"\n", encoding="utf-8",
                                capture_output=True, env=self.env, cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("heartbeat=OK", result.stdout)
        self.assertIn("Đã nhận heartbeat", self.web("/"))

    def test_pin_mismatch(self):
        self.client.pin = bytes(32)
        with self.assertRaises(ssl.SSLError):
            self.client.request("/policy")

    def test_live_commands_and_offline_replay(self):
        import sqlite3
        import json
        from websockets.sync.client import connect
        panel=self.login()
        device=self.client.request("/enroll",dict(code=self.pair(panel),fingerprint="a"*64))
        token=device["access_token"]
        self.web("/commands",csrf=self.value(panel,"csrf"),device_id=device["device_id"],action="plus15")
        with connect(f"wss://127.0.0.1:{self.port}/commands/live",ssl=self.client.context,
                     additional_headers={"Authorization":"Bearer "+token}) as ws:
            items=json.loads(ws.recv(timeout=5))
            self.assertEqual(items[0]["action"],"plus15")
        event=dict(key="unique-event-1",type="blocked_domain",subject="example.org",ts=int(time.time()),
                   duration_sec=0,policy_id=1)
        for _ in range(2):
            self.client.request("/events",dict(ack=[items[0]["id"]],events=[event]),token)
        with closing(sqlite3.connect(self.data/"server.sqlite3")) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM pending").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT count(*) FROM event_log").fetchone()[0],1)
        self.web("/agent-config",csrf=self.value(panel,"csrf"),child_id=1,weekdays=3,weekends=4)
        updated=verify(self.client.request("/policy",token=token),device)
        self.assertEqual((updated["version"],updated["rules"]["weekday_minutes"]),(2,3))

    def test_running_core_with_visible_tray_pulses(self):
        # Drive the same IPC used by the Windows tray; substitute only the OS secret store.
        import json
        import threading
        import shutil
        from unittest.mock import patch
        from agent import runtime
        device=self.client.request("/enroll",dict(code=self.pair(self.login()),fingerprint="b"*64))
        device["upstream"]="192.0.2.1"
        (self.data/"identity.bin").write_bytes(b"test")
        (self.data/"tray.token").write_text("test-token")
        shutil.copyfile(self.data/"localhost.pem",self.data/"tls.pem")
        cache=runtime.Cache(self.data/"cache.db")
        with cache.db:
            cache.put("policy",self.client.request("/policy",token=device["access_token"]))
            cache.put("last_sync",time.time())
        cache.db.close()
        with patch.object(runtime,"unprotect",return_value=device):
            stop=threading.Event()
            core=runtime.Runtime(self.data,stop,0)
        core.client=self.client
        # Exercise the HTTPS heartbeat here; the separate WS test exercises the live channel.
        core.live=lambda:None
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            ipc_port=sock.getsockname()[1]
        with patch.object(runtime,"PORT",ipc_port):
            runner=threading.Thread(target=core.run)
            runner.start()
            try:
                for _ in range(40):
                    req=urllib.request.Request(f"http://127.0.0.1:{ipc_port}/pulse",
                        data=b'{"active":true,"idle":0}',headers={"Authorization":"Bearer test-token"})
                    try:
                        with urllib.request.urlopen(req,timeout=2) as resp:
                            status=json.load(resp)
                        if status["online"] and status["left"]>0:
                            break
                    except urllib.error.URLError:
                        pass
                    time.sleep(.15)
                else:
                    self.fail("Core did not report live policy and quota")
                self.assertEqual(status["device"],device["device_id"][:8])
                self.assertIn("Đã nhận heartbeat",self.web("/"))
            finally:
                stop.set()
                runner.join(5)
                core.cache.db.close()

    def family(self):
        panel=self.login()
        device=self.client.request("/enroll",dict(code=self.pair(panel),fingerprint="e"*64))
        ticket=self.client.request("/child-ticket",{},device["access_token"])["ticket"]
        child=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
             urllib.request.HTTPSHandler(context=self.client.context))
        def kid(path,**fields):
            body=urllib.parse.urlencode(fields).encode() if fields else None
            with child.open(self.url+path,body,timeout=5) as r:
                return r.read().decode()
        page=kid("/child/enter",ticket=ticket)
        return self.value(panel,"csrf"),device,kid,self.value(page,"csrf")

    def test_child_requested_time_once(self):
        csrf,device,kid,child_csrf=self.family()
        for _ in range(2):
            kid("/child/requests",csrf=child_csrf,kind="time")
        parent=self.web("/reports/1")
        rid=self.value(parent,"rid")
        for _ in range(2):
            self.web("/reports/1/review",csrf=csrf,rid=rid,decision="approved")
        self.assertIn("đồng ý cho em thêm 15 phút",kid("/child/report"))
        beat=self.client.request("/heartbeat",dict(policy_version=1,used_sec=0,status="online"),device["access_token"])
        self.assertEqual([c["action"] for c in beat["commands"]],["plus15"])
        with self.assertRaises(urllib.error.HTTPError) as exc:
            kid("/reports/1")
        self.assertEqual(exc.exception.code,401)

    def test_domain_appeal_updates_signed_policy(self):
        csrf,device,kid,kcsrf=self.family()
        kid("/child/requests",csrf=kcsrf,kind="domain",subject="games-01.example.org")
        rid=self.value(self.web("/reports/1"),"rid")
        self.web("/reports/1/review",csrf=csrf,rid=rid,decision="approved")
        rule=verify(self.client.request("/policy",token=device["access_token"]),device)
        from agent.catalog import Catalog
        self.assertEqual(Catalog().decide("games-01.example.org",rule["rules"]),"allow")
        self.assertIn("Phụ huynh đã cho phép miền này",kid("/child/report"))

    def test_shared_report_and_erasure(self):
        csrf,device,kid,kcsrf=self.family()
        event=dict(key="one",type="app_stop",subject="notepad.exe",duration_sec=61,ts=int(time.time()),policy_id=1)
        self.client.request("/events",dict(ack=[],events=[event]),device["access_token"])
        for page in [kid("/child/report"),self.web("/reports/1")]:
            self.assertIn("notepad.exe",page)
            self.assertIn("1 phút 1 giây",page)
        self.assertIn("61",self.web("/reports/1/csv"))
        with self.assertRaises(urllib.error.HTTPError):
            self.web("/reports/1/erase",csrf=csrf,confirm="wrong")
        self.web("/reports/1/erase",csrf=csrf,confirm="Bé Demo")
        with self.assertRaises(urllib.error.HTTPError):
            kid("/child/report")
        with self.assertRaisesRegex(ValueError,"401"):
            self.client.request("/events",dict(ack=[],events=[event]),device["access_token"])
        self.assertTrue(self.client.request("/device/wipe-status",{},device["refresh_token"])["wipe"])
        self.client.request("/device/wipe-status?ack=true",{},device["refresh_token"])
        self.assertFalse(self.client.request("/device/wipe-status",{},device["refresh_token"])["wipe"])

    def test_ownership_guard_and_admin_scope(self):
        import sqlite3
        from server.db import password_hash
        self.login()
        with closing(sqlite3.connect(self.data/"server.sqlite3")) as db, db:
            db.execute("INSERT INTO parent(id,login,salt,verifier,role) VALUES(8,'other','00','unused','parent')")
            db.execute("INSERT INTO child(id,parent_id,alias,policy) VALUES(81,8,'hidden','{}')")
            db.execute("INSERT INTO parent(id,login,salt,verifier,role) VALUES(9,'maint','00',?,'admin')",
                       (password_hash('testing-only-admin','00'),))
        with self.assertRaises(urllib.error.HTTPError) as exc:
            self.web("/reports/81")
        self.assertEqual(exc.exception.code,404)
        self.web("/auth/logout",csrf=self.value(self.web("/"),"csrf"))
        login=self.web("/")
        page=self.web("/auth/login",csrf=self.value(login,"csrf"),login="maint",password="testing-only-admin")
        self.assertIn("Trạng thái dịch vụ",page)
        with self.assertRaises(urllib.error.HTTPError) as exc:
            self.web("/reports/1")
        self.assertEqual(exc.exception.code,403)

    def test_stop_and_next_heartbeat_update_parent(self):
        device = self.client.request("/enroll", dict(code=self.pair(self.login()), fingerprint="c"*64))
        token = device["access_token"]
        beat = dict(policy_version=1, used_sec=70, status="online")
        self.client.request("/heartbeat", beat, token)
        with self.assertRaisesRegex(ValueError, "401"):
            self.client.request("/device/stopped", {}, "invalid")
        self.client.request("/device/stopped", {}, token)
        self.assertIn("Agent đã dừng", self.web("/"))
        self.client.request("/heartbeat", beat, token)
        page = self.web("/")
        self.assertIn("Đã nhận heartbeat", page)
        self.assertNotIn("Agent đã dừng", page)

    def test_request_from_locked_tray_requires_parent(self):
        csrf, device, kid, _ = self.family()
        token = device["access_token"]
        self.web("/commands", csrf=csrf, device_id=device["device_id"], action="lock")
        with self.assertRaisesRegex(ValueError, "401"):
            self.client.request("/device/time-request", {}, "invalid")
        for _ in range(2):
            self.client.request("/device/time-request", {}, token)
        beat = self.client.request("/heartbeat", dict(policy_version=1, used_sec=0, status="online"), token)
        self.assertEqual([row["action"] for row in beat["commands"]], ["lock"])
        import sqlite3
        with closing(sqlite3.connect(self.data/"server.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM child_request WHERE result='pending'").fetchone()[0], 1)
        self.assertIn('data-request-count>1', self.web("/"))

    def test_device_clock_warning_reaches_dashboard(self):
        device = self.client.request("/enroll", dict(code=self.pair(self.login()), fingerprint="c"*64))
        event = dict(key="clock-test", type="clock_drift", subject="", duration_sec=0, ts=int(time.time()),policy_id=1)
        self.client.request("/events", dict(ack=[],events=[event]), device["access_token"])
        self.assertIn("Lần gần nhất giờ máy lệch quá 2 phút", self.web("/"))
