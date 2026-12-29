"""Isolated HTTPS tests for pause/reward and audit, using synthetic data."""
import json, sqlite3, threading, time, unittest, urllib.error
from collections import deque
from contextlib import closing
from agent import runtime
from agent.catalog import Catalog
from agent.engine import tick
from agent.probe import verify
import test_step2

class BonusPause(unittest.TestCase):
    setUp=test_step2.LabFlow.setUp; stop=staticmethod(test_step2.LabFlow.stop)
    web=test_step2.LabFlow.web; value=test_step2.LabFlow.value; login=test_step2.LabFlow.login
    pair=test_step2.LabFlow.pair; family=test_step2.LabFlow.family
    def core(self,dev,policy):
        c=runtime.Runtime.__new__(runtime.Runtime);c.lock=threading.RLock();c.cache=runtime.Cache(self.data/'agent-test.db');self.addCleanup(c.cache.db.close)
        c.state={'bonus':0,'manual':True,'used':0,'warned':[],'grace':0};c.messages=deque(maxlen=15);c.policy=policy
        c.stamp=time.time;c.last_sync=time.time();c.last_ui=time.monotonic();c.uncertain_boot=False;c.catalog=Catalog()
        c.request=lambda path,body:self.client.request(path,body,dev['access_token'])
        return c
    def test_pause_expiry_and_audit(self):
        csrf,dev,kid,_=self.family(); token=dev['access_token']; get=lambda:verify(self.client.request('/policy',token=token),dev)
        self.web('/agent-config',csrf=csrf,child_id=1,weekdays=90,weekends=150,domains='example.org',apps='sample.exe '+('a'*64),group_form='true',games_apps='game.exe',games_minutes=1)
        old=get(); self.assertEqual(old['rules'].get('pause_until',0),0)
        self.web('/reports/1/pause',csrf=csrf,action='pause',base_version=old['version']); policy=get(); end=policy['rules']['pause_until']
        self.assertEqual(policy['version'],old['version']+1)
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            row=db.execute("SELECT at,parent_id,ip,old_value,new_value FROM audit WHERE action='pause'").fetchone()
        self.assertEqual(end-row[0],7200);self.assertEqual(row[1],1);self.assertTrue(row[2].startswith('gcm.'));self.assertEqual(row[3],'Đang áp dụng');self.assertIn('Tạm nghỉ đến',row[4])
        core=self.core(dev,policy);rules=policy['rules']
        core.identity=dev;core.left=100;core.online=True;core.port=53;core.listeners=[];core.system_listeners=[]
        def sample(ts):
            core.stamp=lambda:ts;core.last_sync=ts;core.last_ui=time.monotonic()
            core.reason=tick(core.state,rules,ts,0,False,0)[1]
            core.state['group_used']={'games':60}
            view=core.pulse({'tray_pid':1,'wts_ready':True,'active':False})
            return view,core.classify('www.example.org')
        view,decision=sample(end-1);self.assertTrue(view['paused']);self.assertEqual((view['reason'],view['apps'],view['blocked_groups'],decision),('',[],{},'temporary_allow'))
        core.state['manual']=True
        view,decision=sample(end);self.assertFalse(view['paused']);self.assertIn('tạm khóa',view['reason']);self.assertEqual(decision,'block');self.assertEqual(view['apps'],rules['blocked_apps']);self.assertEqual(view['blocked_groups'],{'game.exe':'Trò chơi'})
        with self.assertRaises(urllib.error.HTTPError) as err:self.web('/reports/1/pause',csrf=csrf,action='resume',base_version=old['version'])
        self.assertEqual(err.exception.code,409)
        self.web('/reports/1/pause',csrf=csrf,action='resume',base_version=policy['version']); resumed=get();self.assertEqual(resumed['rules']['pause_until'],0);self.assertEqual(resumed['version'],policy['version']+1)
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            rows=db.execute("SELECT parent_id,at,ip,old_value,new_value FROM audit WHERE action='pause' ORDER BY id").fetchall()
        self.assertEqual(len(rows),2);self.assertEqual(rows[1][4],'Tiếp tục áp dụng');self.assertTrue(rows[1][3]);self.assertTrue(all(r[0]==1 and r[1]>0 and r[2].startswith('gcm.') for r in rows))
        self.assertIn('Tiếp tục áp dụng',kid('/child/report'))
        print('F4_PAUSE_DURATION_SEC=7200; BEFORE_EXPIRY=TEMPORARY_ALLOW; AT_EXPIRY=BLOCK_AND_LOCK_RULE; APP_AND_GROUP_RULES_SUSPEND_RESUME=PASS; RESUME=PASS; STALE_VERSION=409; PAUSE_AUDIT=2/2; CHILD_AUDIT=PASS',flush=True)
    def test_task_reward_once_and_audit(self):
        csrf,dev,kid,kcsrf=self.family();token=dev['access_token'];policy=verify(self.client.request('/policy',token=token),dev)
        self.web('/reports/1/tasks',csrf=csrf,title='Synthetic task')
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db: tid=db.execute('SELECT id FROM family_task').fetchone()[0]
        route=f'/reports/1/tasks/{tid}/review'
        with self.assertRaises(urllib.error.HTTPError) as err:self.web(route,csrf=csrf,decision='approve')
        self.assertEqual(err.exception.code,409)
        for _ in range(2):kid(f'/child/tasks/{tid}/submit',csrf=kcsrf)
        for _ in range(2):self.web(route,csrf=csrf,decision='approve')
        commands=self.client.request('/heartbeat',dict(status='online',used_sec=0,policy_version=policy['version']),token)['commands']
        self.assertEqual([c['action'] for c in commands],['plus15']);core=self.core(dev,policy)
        ack=core.apply(commands);core.apply(commands);self.assertEqual(core.state['bonus'],15)
        events=[json.loads(r[0]) for r in core.cache.db.execute('SELECT v FROM queue')];core.send_events(events,ack)
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            self.assertEqual(db.execute('SELECT state FROM family_task').fetchone()[0],'approved')
            self.assertEqual(db.execute("SELECT count(*) FROM event_log WHERE type='override_granted'").fetchone()[0],1)
            self.assertEqual(db.execute('SELECT count(*) FROM pending').fetchone()[0],0)
            rows=db.execute("SELECT action,parent_id,at,ip,old_value,new_value FROM audit WHERE action IN ('Giao nhiệm vụ','Xử lý nhiệm vụ') OR command_ref IS NOT NULL ORDER BY id").fetchall()
        self.assertEqual(len(rows),3);self.assertTrue(all(r[1]==1 and r[2]>0 and r[3].startswith('gcm.') for r in rows));self.assertEqual(rows[0][4:],('Chưa giao nhiệm vụ',f'Nhiệm vụ {tid[:8]} · Thưởng 15 phút khi được duyệt'));self.assertEqual(rows[1][4:],('Thưởng 0 phút','Thưởng 15 phút'));self.assertEqual(rows[2][4:],(f'Nhiệm vụ {tid[:8]} · submitted',f'Nhiệm vụ {tid[:8]} · Đã thưởng 15 phút'))
        self.assertIn('Đã thưởng 15 phút',kid('/child/report'))
        print('F1_TASK_REWARD_MINUTES=15; PREMATURE_APPROVAL=409; DUPLICATE_REWARD=0; OVERRIDE_EVENTS=1; TASK_AUDIT=3/3; CHILD_FEEDBACK=PASS',flush=True)
