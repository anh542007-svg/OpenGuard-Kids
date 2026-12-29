import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError

from dnslib import DNSRecord, EDNS0
from fastapi import HTTPException

from agent.catalog import Catalog
from agent.dns import answer
from agent.engine import tick
from agent.runtime import Cache, Runtime
from server.db import default_policy
from server.family import normalize_domain
import test_step2 as original


class RevisionRules(unittest.TestCase):
    def test_warnings_after_time_reward(self):
        rules=dict(default_policy(),weekday_minutes=12,weekend_minutes=12)
        state={}
        stamp=1700000000
        for round_no in range(2):
            messages=[]
            if round_no:
                state["bonus"]+=15
            for _ in range(900 if round_no else 670):
                stamp+=1
                messages.extend(tick(state,rules,stamp,1,True,0)[2])
            self.assertEqual(messages,["Còn tối đa 10 phút.","Còn tối đa 5 phút.","Còn tối đa 1 phút."])

    def test_lowering_quota_does_not_repeat_notices(self):
        rules=dict(default_policy(),weekday_minutes=4,weekend_minutes=4)
        state={}
        messages=[]
        for i in range(90):
            messages.extend(tick(state,rules,1700000000+i,1,True,0)[2])
        self.assertLessEqual(len(messages),1)

    def test_unknown_and_protected(self):
        cat=Catalog()
        for mode,action in [("standard","allow"),("review","block"),("study","block")]:
            rules={"web_mode":mode}
            self.assertEqual(cat.decide("unlisted.example.net",rules),action)
            self.assertEqual(cat.decide("school.edu.vn",rules),"allow")
            self.assertEqual(cat.decide("tongdai111.vn",rules),"allow")
            self.assertEqual(cat.decide("www.google.com",rules),"safesearch")

    def test_inherited_policy_and_appeal(self):
        cat=Catalog()
        rules={"web_mode":"review","blocked_domains":["example.net"],"permitted_domains":["library.example.net"]}
        self.assertEqual(cat.decide("reader.library.example.net",rules),"allow")
        self.assertEqual(cat.decide("other.example.net",rules),"block")
        rules["permitted_domains"]=["example.net"]
        rules["blocked_domains"]=["games.example.net"]
        self.assertEqual(cat.decide("play.games.example.net",rules),"block")

    def test_idn_and_public_suffix(self):
        self.assertEqual(normalize_domain(" bücher.example. "),"xn--bcher-kva.example")
        with self.assertRaises(HTTPException): normalize_domain("co.uk")

    def test_edns_block_receipt_only_on_request(self):
        for edns in (False,True):
            q=DNSRecord.question("games-01.example.org")
            if edns: q.add_ar(EDNS0())
            reply=DNSRecord.parse(answer(q.pack(),lambda _: "block","127.0.0.1"))
            self.assertEqual(reply.header.rcode,3)
            self.assertEqual(bool(reply.ar),edns)
            if edns:
                self.assertEqual(reply.ar[0].rdata[0].data,b"\x00\x0fOGK policy")

    def test_receipt_survives_duplicate_and_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"cache.db"
            core=Runtime.__new__(Runtime)
            core.lock=threading.RLock()
            core.state={"bonus":15}
            core.messages=[]
            core.event=lambda *_:None
            commands=[{"id":"a","action":"plus15"},{"id":"b","action":"lock"}]
            for _ in range(2):
                core.cache=Cache(path)
                with closing(core.cache.db):
                    core.apply(commands)
                    self.assertEqual(core.cache.db.execute("SELECT id,before,after FROM receipt ORDER BY id").fetchall(),
                                     [("a",15,30),("b",0,1)])
                    self.assertEqual(core.state["bonus"],30)


class RevisionFlow(unittest.TestCase):
    setUp=original.LabFlow.setUp
    stop=staticmethod(original.LabFlow.stop)
    web=original.LabFlow.web
    value=original.LabFlow.value
    login=original.LabFlow.login
    pair=original.LabFlow.pair
    family=original.LabFlow.family

    def test_site_preview_ownership_and_signed_rule(self):
        csrf,dev,kid,kcsrf=self.family()
        self.web("/agent-config",csrf=csrf,child_id=1,weekdays=90,weekends=120,web_mode="review")
        preview=self.web("/reports/1/domain-check",csrf=csrf,domain="unlisted.example.net")
        self.assertIn("Miền chưa có trong danh mục",preview)
        from agent.probe import verify
        rules=verify(self.client.request("/policy",token=dev["access_token"]),dev)["rules"]
        self.assertEqual(Catalog().decide("unlisted.example.net",rules),"block")
        with self.assertRaises(HTTPError):
            kid("/reports/1/domain-check",csrf=kcsrf,domain="example.net")

    def test_audit_received_before_and_after(self):
        csrf,device,*_=self.family()
        self.web("/commands",csrf=csrf,device_id=device["device_id"],action="plus15")
        beat=self.client.request("/heartbeat",dict(policy_version=1,used_sec=0,status="online"),device["access_token"])
        key=beat["commands"][0]["id"]
        payload=dict(ack=[key],effects={key:dict(before=15,after=30)},events=[])
        for _ in range(2):
            self.client.request("/events",payload,device["access_token"])
        with closing(sqlite3.connect(self.data/"server.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT old_value,new_value FROM audit WHERE command_ref=?",(key,)).fetchall(),
                             [("Thưởng 15 phút","Thưởng 30 phút")])
        self.assertIn("Thưởng 30 phút",self.web("/reports/1"))

    def test_blocked_sites_counts_and_csv(self):
        csrf,dev,kid,kcsrf=self.family()
        import time
        stamp=int(time.time())
        events=[dict(key="dns-check-"+str(i),type=kind,subject="example.net",duration_sec=0,ts=stamp,policy_id=1)
                for i,kind in enumerate(("domain_query","blocked_domain","blocked_domain"))]
        self.client.request("/events",dict(ack=[],events=events),dev["access_token"])
        self.assertIn("2 lượt chặn",kid("/child/report"))
        self.assertIn("Tra luật cho example.net",self.web("/reports/1"))
        self.assertIn("example.net,2",self.web("/reports/1/csv"))
