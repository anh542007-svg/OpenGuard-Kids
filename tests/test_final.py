import base64
from contextlib import closing
from datetime import datetime
import json
from pathlib import Path
import re
import socket
import sqlite3
import tempfile
import time
import unittest
from urllib.error import HTTPError

from dnslib import DNSRecord
from fastapi import HTTPException
from sqlalchemy import create_engine

from agent import dns
from agent.catalog import Catalog
from agent.engine import tick
from agent.groups import group_status
from agent.maintenance import reset_demo
from agent.probe import verify
from agent.timebase import restore_anchor
from server.analytics import report, ring_parts, VN
from server.db import default_policy
from server.mfa import matching_step, totp
import test_step2 as original


class FinalRules(unittest.TestCase):
    def test_two_group_budgets(self):
        rules=default_policy()
        rules["activity_groups"]={"study":{"apps":["editor.exe"],"minutes":None},"games":{"apps":["puzzle.exe"],"minutes":1}}
        state={}
        for i in range(140):
            tick(state,rules,1700000000+i,1,True,0,"editor.exe" if i<80 else "puzzle.exe")
        self.assertEqual(state["group_used"],{"study":80,"games":60})
        self.assertEqual(group_status(state,rules)[1],{"puzzle.exe":"Trò chơi"})
        self.assertEqual(state["used"],140)

    def test_pause_expires_while_manual_lock_remains(self):
        rules=default_policy()
        rules["pause_until"]=1700000002
        state={"manual":True}
        self.assertFalse(tick(state,rules,1700000001,1,True,0)[1])
        self.assertTrue(tick(state,rules,1700000002,1,True,0)[1])

    def test_full_hour_monotonic_and_idle(self):
        state={}
        rules=default_policy()
        for i in range(3600):
            tick(state,rules,1700000000+i,1,True,0 if i<2400 else i-2399)
        self.assertEqual(state["used"],2700)

    def test_reboot_and_clock_continuity(self):
        state=dict(stamp=1000,mono=30,boot="first")
        self.assertEqual(restore_anchor(state,990,40,905,"first"),(1010,False))
        self.assertTrue(restore_anchor(state,990,3,1100,"second")[1])
        self.assertTrue(restore_anchor(state,990,3,1100,None)[1])

    def test_school_canary_and_suffix(self):
        c=Catalog()
        self.assertEqual(c.decide("lib.school.edu.vn",{"blocked_domains":["school.edu.vn"]}),"allow")
        self.assertEqual(c.decide("use-application-dns.net",{}),"block")
        self.assertEqual(c.decide("sub.dns.google",{}),"block")
        self.assertEqual(c.decide("dns.google.example.org",{}),"allow")

    def test_dns_ptr_and_consecutive_tcp_frames(self):
        services=dns.start(lambda _:"safesearch","192.0.2.1",0)
        try:
            port=services[1].server_address[1]
            with socket.create_connection(("127.0.0.1",port),2) as sock, sock.makefile("rb") as stream:
                for name,qt,ans in [("1.0.0.127.in-addr.arpa","PTR","localhost."),("www.google.com","A","216.239.38.120")]:
                    q=DNSRecord.question(name,qt)
                    raw=q.pack();sock.sendall(len(raw).to_bytes(2,"big")+raw)
                    reply=DNSRecord.parse(stream.read(int.from_bytes(stream.read(2),"big")))
                    self.assertEqual((reply.header.id,str(reply.rr[0].rdata)),(q.header.id,ans))
        finally:
            dns.stop(services)

    def test_totp_standard_and_reused_steps(self):
        secret=base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(totp(secret,1),"287082")
        self.assertEqual(matching_step(secret,"287082",-1,59),1)
        self.assertIsNone(matching_step(secret,"287082",1,59))

    def test_ring_includes_remainder(self):
        legend,_=ring_parts([(str(i),10) for i in range(10)],120)
        self.assertEqual(legend[-1]["name"],"Khác")
        self.assertEqual(legend[-1]["seconds"],80)
        self.assertEqual(sum(a["seconds"] for a in legend),120)

    def test_local_day_and_heat_totals(self):
        stamp=int(datetime(2026,11,19,12,0,tzinfo=VN).timestamp())
        midnight=stamp-12*3600
        engine=create_engine("sqlite://")
        try:
            with engine.begin() as db:
                db.exec_driver_sql("CREATE TABLE event_log(child_id,type,subject,duration_sec,ts)")
                db.exec_driver_sql("INSERT INTO event_log VALUES(?,?,?,?,?)",[(1,"app_stop","a.exe",10,midnight-1),(1,"app_stop","a.exe",20,midnight),(2,"app_stop","b.exe",30,midnight)])
                data=report(db,1,"today",stamp=stamp)
                self.assertEqual((data["total"],data["chart"][0]["value"],sum(data["band_totals"])),(20,20,20))
                self.assertEqual(report(db,1,"day","2026-11-18",stamp)["total"],10)
                with self.assertRaises(HTTPException):
                    report(db,1,"day","2025-11-18",stamp)
        finally:
            engine.dispose()

    def test_reset_demo_does_not_create_activity_backup(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/"agent";source.mkdir()
            (source/"identity.bin").write_bytes(b"fixture")
            (source/"cache.db").write_bytes(b"fixture")
            def release(folder):
                (folder/"identity.bin").unlink()
                (folder/"cache.db").unlink()
            with patch("agent.maintenance.release",side_effect=release) as revoke:
                self.assertTrue(reset_demo(source))
                revoke.assert_called_once_with(source)
            self.assertEqual(list(source.iterdir()),[])
            self.assertEqual(list(Path(tmp).iterdir()),[source])


class FinalIntegration(unittest.TestCase):
    setUp=original.LabFlow.setUp
    stop=staticmethod(original.LabFlow.stop)
    web=original.LabFlow.web
    value=original.LabFlow.value
    login=original.LabFlow.login
    pair=original.LabFlow.pair
    family=original.LabFlow.family

    def test_removed_sample_route_and_empty_real_dashboard(self):
        self.login()
        with self.assertRaises(HTTPError) as ex:
            self.web("/vi-du")
        self.assertEqual(ex.exception.code,404)
        self.assertNotIn("notepad.exe",self.web("/reports/1?period=month"))
        with closing(sqlite3.connect(self.data/"server.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM event_log").fetchone()[0],0)

    def test_signed_pause_groups_and_live_version(self):
        from websockets.sync.client import connect
        csrf,dev,*_=self.family()
        fields=dict(csrf=csrf,child_id=1,weekdays=45,weekends=75,group_form="true",study_apps="editor.exe",games_apps="puzzle.exe",games_minutes=3)
        with self.assertRaises(HTTPError) as ex:
            self.web("/agent-config",**dict(fields,games_apps="editor.exe"))
        self.assertEqual(ex.exception.code,422)
        self.web("/agent-config",**fields)
        self.web("/reports/1/pause",csrf=csrf,base_version=2,action="pause")
        with connect(f"wss://127.0.0.1:{self.port}/commands/live?versions=1",ssl=self.client.context,
                     additional_headers={"Authorization":"Bearer "+dev["access_token"]}) as ws:
            self.assertEqual(json.loads(ws.recv(timeout=5))["version"],3)
        rules=verify(self.client.request("/policy",token=dev["access_token"]),dev)["rules"]
        self.assertEqual(rules["activity_groups"]["games"]["minutes"],3)
        self.assertAlmostEqual(rules["pause_until"]-time.time(),7200,delta=10)
        self.web("/reports/1/pause",csrf=csrf,base_version=3,action="resume")
        self.assertEqual(verify(self.client.request("/policy",token=dev["access_token"]),dev)["rules"]["pause_until"],0)

    def test_family_task_grants_once_and_title_is_encrypted(self):
        csrf,dev,kid,kcsrf=self.family()
        self.web("/reports/1/tasks",title="Đọc sách",csrf=csrf)
        with closing(sqlite3.connect(self.data/"server.sqlite3")) as db:
            task,stored=db.execute("SELECT id,title FROM family_task").fetchone()
        self.assertNotIn("Đọc sách",stored)
        for _ in range(2): kid("/child/tasks/"+task+"/submit",csrf=kcsrf)
        for _ in range(2): self.web("/reports/1/tasks/"+task+"/review",csrf=csrf,decision="approve")
        beat=self.client.request("/heartbeat",dict(status="online",used_sec=0,policy_version=1),dev["access_token"])
        self.assertEqual([c["action"] for c in beat["commands"]],["plus15"])

    def test_device_revocation_leaves_sibling_and_history(self):
        csrf,dev,kid,kcsrf=self.family()
        other=self.client.request("/enroll",dict(code=self.pair(self.web("/")),fingerprint="9"*64))
        for _ in range(2): kid("/child/requests",csrf=kcsrf,kind="time")
        self.web("/reports/1/devices/"+dev["device_id"]+"/revoke",csrf=csrf,confirm=dev["device_id"][:8])
        with self.assertRaisesRegex(ValueError,"401"): self.client.request("/policy",token=dev["access_token"])
        self.assertEqual(verify(self.client.request("/policy",token=other["access_token"]),other)["version"],1)
        self.assertTrue(self.client.request("/device/wipe-status",{},dev["refresh_token"])["wipe"])
        with self.assertRaises(HTTPError): kid("/child/report")
        with closing(sqlite3.connect(self.data/"server.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM event_log WHERE type='unlock_request'").fetchone()[0],1)

    def test_authenticator_setup_and_single_use_recovery(self):
        csrf=self.value(self.login(),"csrf")
        password=self.env["OGK_TEST_PASSWORD"]
        setup=self.web("/tai-khoan/totp/setup",csrf=csrf,password=password)
        secret=re.search(r">([A-Z2-7]{32})</code>",setup)[1]
        result=self.web("/tai-khoan/totp/confirm",csrf=csrf,code=totp(secret,int(time.time())//30))
        codes=re.findall(r"<code>([A-F0-9]{4}(?:-[A-F0-9]{4}){3})</code>",result)
        self.assertEqual(len(codes),6)
        self.web("/auth/logout",csrf=csrf)
        def signin(code):
            return self.web("/auth/login",csrf=self.value(self.web("/"),"csrf"),login="phuhuynh",password=password,second_factor=code)
        accepted=signin(codes[0])
        self.web("/auth/logout",csrf=self.value(accepted,"csrf"))
        with self.assertRaises(HTTPError) as ex: signin(codes[0])
        self.assertEqual(ex.exception.code,401)
        with closing(sqlite3.connect(self.data/"server.sqlite3")) as db:
            stored=db.execute("SELECT secret,recovery FROM two_factor").fetchone()
            self.assertNotIn(secret,stored[0])
            self.assertEqual(len(json.loads(stored[1])),5)
