"""NT acceptance: synthetic data, isolated HTTPS server and local policy logic."""
import json, sqlite3, threading, time, unittest
from collections import deque
from contextlib import closing
from agent.catalog import Catalog, SAFE
from agent.runtime import Runtime, Cache
from agent.probe import verify
import test_step2

class NTLocal(unittest.TestCase):
    def test_nt6_exemption_priority(self):
        cat=Catalog()
        names=sorted(SAFE|{'school.edu.vn','university.edu','khanacademy.org'})
        count=0
        for mode in ('standard','review','study'):
            for name in names:
                rules={'web_mode':mode,'blocked_domains':[name,'www.'+name]}
                for query in (name,'www.'+name):
                    self.assertEqual(cat.decide(query,rules),'allow');count+=1
        print(f'NT6_DOMAIN_EXEMPTIONS={count}/{count}; OS emergency calling not tested',flush=True)

    def test_nt4_core_domain_reason(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            core=Runtime.__new__(Runtime);core.cache=Cache(Path(tmp)/'cache.db')
            try:
                core.lock=threading.RLock();core.catalog=Catalog();core.messages=deque(maxlen=15)
                core.last_ui=time.monotonic();core.uncertain_boot=False;core.stamp=time.time;core.last_sync=time.time()
                core.policy={'version':1,'rules':{'web_mode':'standard','blocked_domains':['example.org']}}
                self.assertEqual(core.classify('www.example.org'),'block')
                self.assertIn('Phụ huynh đã chặn miền example.org',core.messages[-1])
                self.assertEqual(core.classify('www.khanacademy.org'),'allow')
                queued=[json.loads(r[0]) for r in core.cache.db.execute('SELECT v FROM queue')]
                self.assertEqual([(r['type'],r['subject']) for r in queued],[('blocked_domain','example.org'),('domain_query','khanacademy.org')])
            finally: core.cache.db.close()
        print('NT4_CORE_REASON=PASS; tray rendering not tested; NT2_QUEUE_REGISTERED_DOMAIN=PASS',flush=True)

class NTHttps(unittest.TestCase):
    setUp=test_step2.LabFlow.setUp; stop=staticmethod(test_step2.LabFlow.stop);web=test_step2.LabFlow.web;value=test_step2.LabFlow.value;login=test_step2.LabFlow.login;pair=test_step2.LabFlow.pair;family=test_step2.LabFlow.family
    def test_nt2_metadata_validation(self):
        _,dev,_,_=self.family(); token=dev['access_token']
        def event(key,kind,subject,**kwargs):
            return dict(key=key,type=kind,subject=subject,duration_sec=0,ts=int(time.time()),policy_id=1,**kwargs)
        invalid=[event('url','domain_query','https://example.org/private?q=1'),event('path','app_start',r'C:\private\notes.exe'),event('title','app_start','Private document title'),event('keys','app_start','notepad.exe',keystrokes='synthetic'),event('screen','app_start','notepad.exe',screenshot='synthetic'),event('state','locked','private text')]
        for row in invalid:
            with self.assertRaisesRegex(ValueError,'422'): self.client.request('/events',dict(ack=[],events=[row]),token)
        self.client.request('/events',dict(ack=[],events=[event('domain','domain_query','www.example.org'),event('app','app_start','notepad.exe')]),token)
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            self.assertEqual(db.execute('SELECT type,subject FROM event_log ORDER BY type').fetchall(),[('app_start','notepad.exe'),('domain_query','example.org')])
        print('NT2_INVALID_METADATA_REJECTED=6/6; ACCEPTED_METADATA=2/2',flush=True)
    def test_nt3_appeal_audit(self):
        csrf,dev,kid,kcsrf=self.family(); name='games-01.example.org'
        for _ in range(2): kid('/child/requests',csrf=kcsrf,kind='domain',subject=name)
        rid=self.value(self.web('/reports/1'),'rid')
        self.web('/reports/1/review',csrf=csrf,rid=rid,decision='approved')
        policy=verify(self.client.request('/policy',token=dev['access_token']),dev)
        self.assertEqual(Catalog().decide(name,policy['rules']),'allow')
        self.assertIn('Phụ huynh đã cho phép miền này',kid('/child/report'))
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            self.assertEqual(db.execute('SELECT subject,result FROM child_request').fetchall(),[(name,'approved')])
            rows=db.execute("SELECT action,parent_id,at,ip,old_value,new_value FROM audit WHERE action IN ('policy','review') ORDER BY id").fetchall()
            self.assertEqual(len(rows),2)
            for a,p,t,ip,o,n in rows: self.assertEqual(p,1);self.assertGreater(t,0);self.assertTrue(ip.startswith('gcm.'));self.assertIsNotNone(o);self.assertIsNotNone(n)
            self.assertNotIn(name,json.loads(rows[0][4]).get('permitted_domains',[]));self.assertIn(name,json.loads(rows[0][5])['permitted_domains'])
            self.assertEqual(rows[1][4:],(f'Yêu cầu {rid[:8]} · pending',f'Yêu cầu {rid[:8]} · approved'))
        self.assertIn('Ai đã thay đổi quy tắc?',kid('/child/report'))
        print('NT3_APPEAL_DUPLICATE=0; SIGNED_POLICY_UPDATED=PASS; CHILD_FEEDBACK=PASS; F44_APPEAL_AUDIT=2/2',flush=True)
