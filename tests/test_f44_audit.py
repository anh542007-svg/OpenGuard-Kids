"""F4.4: audit completeness, owner scoping, and privacy-preserving erasure."""
import re
import sqlite3
import time
import unittest
from contextlib import closing
from urllib.error import HTTPError
import test_step2 as lab


class AuditCoverage(unittest.TestCase):
    setUp = lab.LabFlow.setUp
    stop = staticmethod(lab.LabFlow.stop)
    web = lab.LabFlow.web
    value = lab.LabFlow.value
    login = lab.LabFlow.login
    pair = lab.LabFlow.pair
    family = lab.LabFlow.family

    def rows(self, where, args=()):
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            return db.execute('SELECT parent_id,child_id,at,action,ip,old_value,new_value FROM audit '+where+' ORDER BY id',args).fetchall()

    def fields(self, rows):
        self.assertTrue(rows)
        for actor,child,stamp,action,ip,old,new in rows:
            self.assertEqual(actor,1)
            self.assertGreater(stamp,0)
            self.assertTrue(action)
            self.assertTrue(ip.startswith('gcm.'))
            self.assertTrue(old)
            self.assertTrue(new)

    def test_pair_expiry_replay_and_audit(self):
        panel=self.login(); csrf=self.value(panel,'csrf')
        self.web('/children/create',csrf=csrf,alias='Audit test child')
        def issue():
            return re.search(r'<output>([A-Z0-9]{8})</output>',self.web('/pair',csrf=csrf,child_id=2,consent='yes'))[1]
        first=issue(); second=issue()
        # The newly issued code replaces the previous code. Expire the new one explicitly.
        with self.assertRaisesRegex(ValueError,'400'):
            self.client.request('/enroll',dict(code=first,fingerprint='a'*64))
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db, db:
            db.execute('UPDATE pairing SET expires=0 WHERE child_id=2')
        with self.assertRaisesRegex(ValueError,'400'):
            self.client.request('/enroll',dict(code=second,fingerprint='a'*64))
        third=issue(); body=dict(code=third,fingerprint='a'*64)
        dev=self.client.request('/enroll',body)
        with self.assertRaisesRegex(ValueError,'400'):
            self.client.request('/enroll',body)
        rows=self.rows('WHERE child_id=2');self.fields(rows)
        self.assertEqual([r[3] for r in rows],['child_created','consent_pair','consent_pair','consent_pair','device_enrolled'])
        self.assertEqual([r[5] for r in rows[1:4]],['Mã ghép còn hiệu lực: 0','Mã ghép còn hiệu lực: 1','Mã ghép còn hiệu lực: 0'])
        self.assertIn(dev['device_id'][:8],rows[-1][6])
        for secret in (first,second,third,dev['access_token'],dev['refresh_token'],body['fingerprint']):
            self.assertNotIn(secret,str(rows))
        before=len(rows)
        with self.assertRaises(HTTPError) as err:self.web('/pair',csrf='wrong',child_id=2,consent='yes')
        self.assertEqual(err.exception.code,403)
        self.assertEqual(len(self.rows('WHERE child_id=2')),before)
        print('F44_PAIR_AUDIT=PASS; EXPIRED_REPLACED_REUSED=3/3 REJECTED; SECRET_LOG=0',flush=True)

    def test_revoke_audit_and_child_scope(self):
        csrf,dev,kid,_=self.family()
        self.web('/children/create',csrf=csrf,alias='Other profile')
        self.web('/agent-config',csrf=csrf,child_id=2,weekdays=777,weekends=888)
        page=self.web('/pair',csrf=csrf,child_id=1,consent='yes')
        code=re.search(r'<output>([A-Z0-9]{8})</output>',page)[1]
        sibling=self.client.request('/enroll',dict(code=code,fingerprint='b'*64))
        did=sibling['device_id'];url=f'/reports/1/devices/{did}/revoke'
        with self.assertRaises(HTTPError) as err:self.web(url,csrf=csrf,confirm='wrong')
        self.assertEqual(err.exception.code,422)
        for _ in range(2): self.web(url,csrf=csrf,confirm=did[:8])
        rows=self.rows("WHERE action='device_revoked'");self.fields(rows)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0][1],1)
        self.assertEqual(rows[0][5],f'Máy {did[:8]} · đang ghép')
        self.assertEqual(rows[0][6],f'Máy {did[:8]} · đã ngắt ghép, chờ xác nhận xóa cache')
        for html in (self.web('/reports/1'),kid('/child/report')):
            for text in ('IP: 127.0.0.1','Ngắt ghép thiết bị',did[:8],'đã ngắt ghép','phuhuynh'):
                self.assertIn(text,html)
            self.assertNotIn('Other profile',html)
            self.assertNotIn('"weekday_minutes": 777',html)
            self.assertNotIn('&#34;weekday_minutes&#34;: 777',html)
        for url in ('/reports/2','/tai-khoan'):
            with self.assertRaises(HTTPError) as err:kid(url)
            self.assertIn(err.exception.code,(401,403))
        self.assertIn('777',self.web('/reports/2'))
        with self.assertRaisesRegex(ValueError,'401'):self.client.request('/policy',token=sibling['access_token'])
        self.client.request('/policy',token=dev['access_token'])
        print('F44_REVOKE_AUDIT=PASS; DUPLICATE=0; CHILD_IP_SCOPE=PASS; SIBLING_ACTIVE=PASS',flush=True)

    def test_erasure_account_audit_and_mfa(self):
        from server.mfa import totp
        panel=self.login();csrf=self.value(panel,'csrf');pw=self.env['OGK_TEST_PASSWORD']
        self.web('/children/create',csrf=csrf,alias='Erase-audit-test-only')
        self.web('/reports/2/erase',csrf=csrf,confirm='Erase-audit-test-only')
        self.assertEqual(self.rows('WHERE child_id=2'),[])
        rows=self.rows('WHERE child_id IS NULL');self.fields(rows)
        self.assertEqual([r[3] for r in rows],['child_erased'])
        self.assertNotIn('Erase-audit-test-only',str(rows))
        self.assertIn('Xóa hồ sơ',self.web('/tai-khoan'))
        self.assertNotIn('Đã xóa hồ sơ trên máy chủ',self.web('/reports/1'))
        page=self.web('/tai-khoan/totp/setup',csrf=csrf,password=pw)
        secret=re.search(r'<code style="overflow-wrap:anywhere">([A-Z2-7]+)</code>',page)[1]
        page=self.web('/tai-khoan/totp/confirm',csrf=csrf,code=totp(secret,int(time.time())//30))
        recovery=re.search(r'<code>([A-F0-9]{4}(?:-[A-F0-9]{4}){3})</code>',page)[1]
        self.web('/tai-khoan/totp/disable',csrf=csrf,password=pw,code=recovery)
        rows=self.rows('WHERE child_id IS NULL');self.fields(rows)
        self.assertEqual([r[3] for r in rows],['child_erased','totp_setup','totp_enabled','totp_disabled'])
        for sensitive in (secret,recovery,pw,'Erase-audit-test-only'):
            self.assertNotIn(sensitive,str(rows))
        page=self.web('/tai-khoan')
        for label in ('Xóa hồ sơ','Thiết lập TOTP','Bật TOTP','Tắt TOTP','IP: 127.0.0.1'):
            self.assertIn(label,page)
        print('F44_ACCOUNT_AUDIT=PASS; ERASED_CHILD_LINKS=0; AUTH_SECRETS_LOG=0',flush=True)
