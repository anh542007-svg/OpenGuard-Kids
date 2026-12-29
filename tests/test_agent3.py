import csv
import tempfile
import unittest
from pathlib import Path
from dnslib import DNSRecord, RCODE
from agent.catalog import Catalog,ROOT
from agent.engine import tick
from agent.dns import answer
from agent.runtime import Cache

RULES=dict(weekday_minutes=3,weekend_minutes=3,allowed_slots=[[True]*48 for _ in range(7)])
STAMP=1745337600


class AgentRules(unittest.TestCase):
    def test_quota_grace(self):
        state={}
        for i in range(180):
            left,reason,msg=tick(state,RULES,STAMP+i,1,True,0)
        self.assertEqual((left,reason),(0,""))
        self.assertTrue(msg)
        self.assertTrue(tick(state,RULES,STAMP+240,0,False,0)[1])

    def test_idle_and_suspend(self):
        state={}
        for delta,idle,active in [(1,301,True),(1,0,False),(60,0,True)]:
            tick(state,RULES,STAMP,delta,active,idle)
        self.assertEqual(state["used"],0)

    def test_clock_rollback(self):
        state={}
        tick(state,RULES,STAMP,1,True,0)
        tick(state,RULES,STAMP-3*3600,1,True,0)
        self.assertEqual(state["used"],2)

    def test_schedule(self):
        _,reason,_=tick({},dict(RULES,allowed_slots=[[False]*48]*7),STAMP,1,True,0)
        self.assertIn("lịch",reason)

    def test_warning(self):
        state={}
        messages=[]
        for t in range(125):
            messages.extend(tick(state,RULES,STAMP+t,1,True,0)[2])
        self.assertEqual(messages,["Còn tối đa 1 phút."])

    def test_domains(self):
        cat=Catalog()
        self.assertGreaterEqual(len(cat.entries),200)
        with (ROOT/"agent/data/dns-tests.csv").open() as f:
            rows=list(csv.DictReader(f))
        self.assertEqual(len(rows),70)
        for row in rows:
            self.assertEqual(cat.decide(row["domain"],{}),row["expected"])

    def test_immutable_exemption(self):
        self.assertEqual(Catalog().decide("www.tongdai111.vn",{"blocked_domains":["tongdai111.vn"]}),"allow")

    def test_suffix_boundary(self):
        cat=Catalog()
        self.assertEqual(cat.decide("www.facebook.com.",{}),"block")
        self.assertEqual(cat.decide("notfacebook.com",{}),"allow")

    def test_dns_wire_response(self):
        cat=Catalog()
        for name,code in [("games-01.example.org",RCODE.NXDOMAIN),("www.google.com",RCODE.NOERROR)]:
            req=DNSRecord.question(name)
            resp=DNSRecord.parse(answer(req.pack(),lambda n:cat.decide(n,{}),"127.0.0.1"))
            self.assertEqual((resp.header.id,resp.header.rcode),(req.header.id,code))
            if resp.rr:
                self.assertEqual(str(resp.rr[0].rdata),"216.239.38.120")

    def test_cache_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"cache.db"
            store=Cache(path)
            with store.db:
                store.put("state",{"used":91})
            store.db.close()
            reopened=Cache(path)
            self.assertEqual(reopened.get("state")["used"],91)
            reopened.db.close()

    def test_udp_and_tcp(self):
        import socket
        from agent.dns import start,stop
        with socket.socket() as probe:
            probe.bind(("127.0.0.1",0))
            port=probe.getsockname()[1]
        servers=start(lambda n:"block","127.0.0.1",port)
        try:
            for tcp in (False,True):
                q=DNSRecord.question("www.example.org")
                reply=DNSRecord.parse(q.send("127.0.0.1",port,tcp=tcp,timeout=3))
                self.assertEqual(reply.header.rcode,RCODE.NXDOMAIN)
        finally:
            stop(servers)
