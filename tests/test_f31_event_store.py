import unittest, time
from pathlib import Path
from sqlalchemy import create_engine
from server.event_store import store
from server.analytics import report

ROOT=Path(__file__).resolve().parents[1]

class F31(unittest.TestCase):
    def setUp(self):
        self.engine=create_engine('sqlite://')
        self.addCleanup(self.engine.dispose)
        self.stamp=int(time.time())-30
        with self.engine.begin() as db:
            db.exec_driver_sql('PRAGMA foreign_keys=ON')
            for name in ('001_initial.sql','002_agent.sql','003_family.sql'):
                for statement in (ROOT/'server/migrations'/name).read_text().split(';'):
                    if statement.strip(): db.exec_driver_sql(statement)
            db.exec_driver_sql("INSERT INTO parent(id,login,salt,verifier) VALUES(1,'p','s','v')")
            db.exec_driver_sql("INSERT INTO child(id,parent_id,alias,policy) VALUES(1,1,'c','{}'),(2,1,'d','{}')")
            for dev,child in [('a',1),('b',2)]:
                db.exec_driver_sql('INSERT INTO device(id,child_id,fingerprint_hash,access_hash,access_until,refresh_hash,refresh_until) VALUES(?,?,?,?,?,?,?)',(dev,child,dev,dev,1,dev,1))
            for row in [('a','old',1,'app_stop','demo.exe',30,self.stamp,1),('a','drift',1,'clock_drift','',0,self.stamp,1),('b','old',2,'locked','',0,self.stamp,1)]:
                db.exec_driver_sql('INSERT INTO event_log VALUES(?,?,?,?,?,?,?,?)',row)
            self.before=report(db,1,'today',stamp=self.stamp+1)['total']
            for stmt in (ROOT/'server/migrations/008_event_schema.sql').read_text().split(';'):
                if stmt.strip(): db.exec_driver_sql(stmt)
    def test_migration_preserves_reports_and_warning(self):
        with self.engine.begin() as db:
            self.assertEqual({r[1] for r in db.exec_driver_sql('PRAGMA table_info(event_log)')},{'ts','device_id','child_id','type','subject','duration_sec','policy_id'})
            self.assertEqual(db.exec_driver_sql('SELECT count(*) FROM event_log').scalar_one(),2)
            self.assertEqual(db.exec_driver_sql('SELECT count(*) FROM event_receipt').scalar_one(),3)
            self.assertEqual(db.exec_driver_sql('SELECT max(ts) FROM clock_warning WHERE device_id=\'a\'').scalar_one(),self.stamp)
            self.assertEqual(report(db,1,'today',stamp=self.stamp+1)['total'],self.before)
    def test_replay_existing_and_new(self):
        with self.engine.begin() as db:
            self.assertFalse(store(db,'a',1,'old','app_stop','demo.exe',30,self.stamp,1))
            self.assertFalse(store(db,'a',1,'drift','clock_drift','',0,self.stamp,1))
            for key,kind,subject,duration in [('new','blocked_app','game.exe',0),('clock2','clock_drift','',0),('request','unlock_request','',0)]:
                self.assertTrue(store(db,'a',1,key,kind,subject,duration,self.stamp,1))
                self.assertFalse(store(db,'a',1,key,kind,subject,duration,self.stamp,1))
            self.assertEqual(db.exec_driver_sql('SELECT count(*) FROM event_log').scalar_one(),4)
            self.assertEqual(db.exec_driver_sql('SELECT count(*) FROM clock_warning').scalar_one(),2)
            self.assertTrue(store(db,'b',2,'new','locked','',0,self.stamp,1))
    def test_invalid_type_transaction_rolls_back(self):
        from sqlalchemy.exc import IntegrityError
        with self.assertRaises(IntegrityError):
            with self.engine.begin() as db: store(db,'a',1,'bad','invalid','',0,self.stamp,1)
        with self.engine.begin() as db:
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM event_receipt WHERE batch_key='bad'").scalar_one(),0)
    def test_erasure_cascades(self):
        with self.engine.begin() as db:
            db.exec_driver_sql('DELETE FROM event_log WHERE child_id=1')
            db.exec_driver_sql('DELETE FROM device WHERE child_id=1')
            db.exec_driver_sql('DELETE FROM child WHERE id=1')
            self.assertEqual(db.exec_driver_sql('SELECT count(*) FROM event_receipt').scalar_one(),1)
            self.assertEqual(db.exec_driver_sql('SELECT count(*) FROM clock_warning').scalar_one(),0)
            self.assertEqual(db.exec_driver_sql('SELECT count(*) FROM event_log').scalar_one(),1)
            self.assertEqual(db.exec_driver_sql('PRAGMA foreign_key_check').all(),[])
    def test_retention(self):
        with self.engine.begin() as db:
            old=self.stamp-91*86400
            store(db,'a',1,'expired','app_stop','demo.exe',30,old,1)
            store(db,'a',1,'expired-clock','clock_drift','',0,old,1)
            for table in ('event_log','event_receipt','clock_warning'):
                db.exec_driver_sql(f'DELETE FROM {table} WHERE ts<?',(self.stamp-90*86400,))
                self.assertEqual(db.exec_driver_sql(f'SELECT count(*) FROM {table} WHERE ts<?',(self.stamp-90*86400,)).scalar_one(),0)
            self.assertEqual(db.exec_driver_sql('SELECT count(*) FROM event_receipt').scalar_one(),3)

if __name__=='__main__': unittest.main(verbosity=2)
