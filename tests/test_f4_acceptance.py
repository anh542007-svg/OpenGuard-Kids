"""F4 integration: temporary HTTPS server, generated identities and test profiles only."""
import base64
import copy
import json
import re
import sqlite3
import unittest
from contextlib import closing
from collections import deque
import threading
import test_step2
from agent.probe import verify
from cryptography.exceptions import InvalidSignature

class F4Acceptance(unittest.TestCase):
    setUp = test_step2.LabFlow.setUp
    stop = staticmethod(test_step2.LabFlow.stop)
    web = test_step2.LabFlow.web
    value = test_step2.LabFlow.value
    login = test_step2.LabFlow.login
    pair = test_step2.LabFlow.pair
    family = test_step2.LabFlow.family

    def test_f41_f43_isolated_policies_and_tampering(self):
        panel=self.login(); csrf=self.value(panel,'csrf')
        self.web('/children/create',csrf=csrf,alias='Test second profile')
        def enroll(cid, fingerprint):
            page=self.web('/pair',csrf=csrf,child_id=cid,consent='yes')
            code=re.search(r'<output>([A-Z0-9]{8})</output>',page)[1]
            return self.client.request('/enroll',dict(code=code,fingerprint=fingerprint*64))
        devices=[enroll(1,'a'),enroll(1,'b'),enroll(2,'c')]
        def get(d):return self.client.request('/policy',token=d['access_token'])
        self.assertEqual([verify(get(d),d)['version'] for d in devices],[1,1,1])
        self.web('/agent-config',csrf=csrf,child_id=1,weekdays=45,weekends=60)
        envelopes=[get(d) for d in devices]
        self.assertEqual([(verify(e,d)['version'],verify(e,d)['rules']['weekday_minutes']) for e,d in zip(envelopes,devices)],[(2,45),(2,45),(1,90)])
        for env,d in zip(envelopes,devices):
            e=copy.deepcopy(env);e['payload']['rules']['weekday_minutes']+=1
            with self.assertRaises(InvalidSignature):verify(e,d)
            e=copy.deepcopy(env);sig=bytearray(base64.b64decode(e['signature']));sig[0]^=1;e['signature']=base64.b64encode(sig).decode()
            with self.assertRaises(InvalidSignature):verify(e,d)
        with self.assertRaisesRegex(ValueError,'thiết bị khác'):verify(envelopes[0],devices[1])
        self.web('/commands',csrf=csrf,device_id=devices[0]['device_id'],action='lock')
        beat=lambda d:self.client.request('/heartbeat',dict(status='online',used_sec=0,policy_version=verify(get(d),d)['version']),d['access_token'])['commands']
        self.assertEqual([len(beat(d)) for d in devices],[1,0,0])
        print('F4.1 profiles=2 devices=3 scoped_updates=2/2 untouched_sibling=1/1; F4.3 tampered_content=3/3 tampered_signature=3/3 wrong_device=1/1; command_target=1/3',flush=True)

    def test_f44_policy_command_audit_and_child_view(self):
        from agent import runtime
        csrf,device,kid,_=self.family(); token=device['access_token']
        self.web('/agent-config',csrf=csrf,child_id=1,weekdays=45,weekends=60)
        # Use the production command application and event sending code, without Windows-specific startup.
        core=runtime.Runtime.__new__(runtime.Runtime)
        core.lock=threading.RLock();core.cache=runtime.Cache(self.data/'test-agent-cache.db')
        self.addCleanup(core.cache.db.close)
        core.state={'bonus':0,'manual':False};core.messages=deque(maxlen=15)
        core.policy=verify(self.client.request('/policy',token=token),device)
        import time
        core.stamp=time.time
        core.request=lambda path,body:self.client.request(path,body,token)
        for action in ('plus15','lock','unlock'):
            self.web('/commands',csrf=csrf,device_id=device['device_id'],action=action)
            commands=self.client.request('/heartbeat',dict(status='online',used_sec=0,policy_version=2),token)['commands']
            self.assertEqual(len(commands),1);self.assertEqual(commands[0]['action'],action)
            ack=core.apply(commands); core.apply(commands) # repeat does not grant twice
            events=[json.loads(r[0]) for r in core.cache.db.execute('SELECT v FROM queue')]
            core.send_events(events,ack)
            with core.cache.db:core.cache.db.execute('DELETE FROM queue')
        self.assertEqual(core.state['bonus'],15);self.assertFalse(core.state['manual'])
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            rows=db.execute('SELECT parent_id,at,ip,old_value,new_value,command_ref FROM audit WHERE command_ref IS NOT NULL ORDER BY id').fetchall()
            self.assertEqual(len(rows),3)
            for pid,at,ip,old,new,ref in rows:
                self.assertEqual(pid,1);self.assertGreater(at,0);self.assertTrue(ip.startswith('gcm.'));self.assertTrue(ref)
            self.assertEqual([(r[3],r[4]) for r in rows],[('Thưởng 0 phút','Thưởng 15 phút'),('Luật khóa thủ công tắt','Luật khóa thủ công bật'),('Luật khóa thủ công bật','Luật khóa thủ công tắt')])
            old,new=db.execute("SELECT old_value,new_value FROM audit WHERE action='policy' ORDER BY id DESC LIMIT 1").fetchone()
            self.assertEqual((json.loads(old)['weekday_minutes'],json.loads(new)['weekday_minutes']),(90,45))
        parent_page=self.web('/reports/1');child_page=kid('/child/report')
        for page in (parent_page,child_page):
            for value in ('phuhuynh','Thưởng 15 phút','Luật khóa thủ công bật','Luật khóa thủ công tắt','Ai đã thay đổi quy tắc?'):
                self.assertIn(value,page)
        self.assertIn('IP: 127.0.0.1',parent_page);self.assertIn('IP: 127.0.0.1',child_page)
        print('F4.4 audit policy=90->45, emergency_commands=3/3 actual_agent_apply_ack, duplicate_grant=0; parent_and_child_view=PASS; IP scoped parent and child',flush=True)
