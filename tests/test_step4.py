from contextlib import closing
import base64
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi import HTTPException
from cryptography.exceptions import InvalidTag

from agent.usage import Usage,app_name
from server.family import normalize_domain,duration
from server.privacy import seal,reveal,cipher
from server.db import ROOT
from lab.measure import percentile


class ReportRules(unittest.TestCase):
    def test_exe_name_only(self):
        self.assertEqual(app_name("Notepad.EXE"),"notepad.exe")
        self.assertEqual(app_name(r"C:\local\note.exe"),"")
        self.assertEqual(app_name("Picture of homework"),"")

    def test_foreground_durations(self):
        u=Usage()
        events=[]
        emit=lambda *e:events.append(e)
        for name,delta in [("a.exe",.75),("a.exe",.75),("b.exe",1),("",1),("a.exe",.5)]:
            u.sample(name,delta,emit)
        u.flush(emit)
        self.assertEqual(sum(e[2] for e in events if e[0]=="app_stop"),3)
        self.assertEqual(sum(e[0]=="app_start" for e in events),3)

    def test_pause(self):
        u=Usage()
        seen=[]
        u.sample("notepad.exe",65,lambda *v:seen.append(v))
        u.flush(lambda *v:seen.append(v))
        self.assertFalse(any(v[0]=="app_stop" for v in seen))

    def test_domain(self):
        self.assertEqual(normalize_domain(" Example.ORG. "),"example.org")
        for bad in ["https://example.org/x","example.org/x","x@y.org","x..org","a.*"]:
            with self.assertRaises(HTTPException):
                normalize_domain(bad)

    def test_report_format(self):
        self.assertEqual(duration(61),"1 phút 1 giây")
        self.assertEqual(duration(0),"0 giây")

    def test_measure_percentile(self):
        self.assertEqual(percentile(range(1,31),.95),29)

    def test_encrypted_fields(self):
        with patch.dict(os.environ,{"OGK_DATA_KEY":base64.b64encode(os.urandom(32)).decode()}):
            cipher.cache_clear()
            value=seal("Bé Demo","alias")
            self.assertEqual(reveal(value,"alias"),"Bé Demo")
            self.assertNotEqual(seal("Bé Demo","alias"),value)
            with self.assertRaises(InvalidTag):
                reveal(value,"ip")
            cipher.cache_clear()

    def test_upgrade_existing_v2(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"server.sqlite3"
            db=sqlite3.connect(path)
            for file in ["001_initial.sql","002_agent.sql"]:
                db.executescript((ROOT/"server/migrations"/file).read_text())
            db.executescript("""INSERT INTO parent(id,login,salt,verifier) VALUES(1,'test','00','old');
                INSERT INTO child VALUES(7,1,'Demo','{}',2);
                INSERT INTO audit(at,parent_id,child_id,action,ip) VALUES(1,1,7,'policy','127.0.0.1');
                PRAGMA user_version=2;""")
            db.close()
            env=dict(os.environ,OGK_DATA=tmp,OGK_DATA_KEY=base64.b64encode(os.urandom(32)).decode())
            subprocess.run([sys.executable,"-c","from server.db import setup; setup(); setup()"],cwd=ROOT,env=env,check=True)
            with closing(sqlite3.connect(path)) as db, db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],8)
                self.assertEqual([r[1] for r in db.execute("PRAGMA table_info(event_log)")],
                                 ["ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"])
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
                self.assertEqual(db.execute("PRAGMA quick_check").fetchone()[0], "ok")
                self.assertEqual(db.execute("SELECT count(*) FROM event_receipt").fetchone()[0], 0)
                self.assertEqual(db.execute("SELECT count(*) FROM clock_warning").fetchone()[0], 0)
                self.assertTrue(db.execute("SELECT alias FROM child WHERE id=7").fetchone()[0].startswith("gcm."))
                self.assertEqual(db.execute("SELECT count(*) FROM audit").fetchone()[0],1)

    def test_purge_removes_local_cache_before_ack(self):
        from agent.erase import finish
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            for n in ("identity.bin","cache.db","cache.db-wal","tray.token","wipe.bin"):
                (folder/n).write_bytes(b"lab")
            callback=Mock()
            def ack(path,body,token):
                self.assertFalse((folder/"cache.db").exists())
                self.assertFalse((folder/"identity.bin").exists())
                self.assertEqual(token,"test-key")
                return {"wipe":True}
            callback.request.side_effect=ack
            with patch("agent.runtime.unprotect",return_value={"refresh_token":"test-key"}),patch("agent.erase.LabClient",return_value=callback):
                self.assertTrue(finish(folder))
                self.assertFalse(finish(folder))

    def test_retention(self):
        with tempfile.TemporaryDirectory() as tmp:
            env=dict(os.environ,OGK_DATA=tmp,OGK_DATA_KEY=base64.b64encode(os.urandom(32)).decode())
            subprocess.run([sys.executable,"-c","from server.db import setup;setup('temporary-lab-pass')"],env=env,cwd=ROOT,check=True)
            path=Path(tmp)/"server.sqlite3"
            with closing(sqlite3.connect(path)) as db, db:
                for age in (89,91):
                    db.execute("INSERT INTO audit(at,action,ip) VALUES(?,?,?)",(int(time.time())-age*86400,"test","mock"))
            subprocess.run([sys.executable,"-c","from server.family import cleanup;cleanup()"],env=env,cwd=ROOT,check=True)
            with closing(sqlite3.connect(path)) as db, db:
                self.assertEqual(db.execute("SELECT count(*) FROM audit").fetchone()[0],1)
