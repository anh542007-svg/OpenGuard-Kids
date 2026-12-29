"""F5.1/F5.2 HTTPS sandbox checks; no real accounts or database."""
import hashlib
import sqlite3
import unittest
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
import test_step2

class F5AuthAcceptance(unittest.TestCase):
    setUp=test_step2.LabFlow.setUp
    stop=staticmethod(test_step2.LabFlow.stop)
    web=test_step2.LabFlow.web
    value=test_step2.LabFlow.value
    login=test_step2.LabFlow.login
    pair=test_step2.LabFlow.pair
    family=test_step2.LabFlow.family

    def status(self, fn, path, expected, **fields):
        with self.assertRaises(urllib.error.HTTPError) as e:
            fn(path, **fields)
        self.assertEqual(e.exception.code, expected, path)

    def test_f51_password_lock_and_ip_limit(self):
        csrf=self.value(self.home,'csrf'); pw=self.env['OGK_TEST_PASSWORD']
        self.status(self.web,'/auth/login',403,login='phuhuynh',password=pw,csrf='invalid')
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            salt,verifier=db.execute('SELECT salt,verifier FROM parent WHERE id=1').fetchone()
        from passlib.hash import scrypt
        self.assertTrue(verifier.startswith('$scrypt$ln=15,r=8,p=1$'))
        self.assertTrue(scrypt.verify(pw, verifier))
        self.assertEqual(scrypt.from_string(verifier).salt, bytes.fromhex(salt))
        for i in range(5):
            self.status(self.web,'/auth/login',401,login='phuhuynh',password='wrong-test-only',csrf=csrf)
        self.status(self.web,'/auth/login',429,login='phuhuynh',password=pw,csrf=csrf)
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            lock=db.execute('SELECT locked_until FROM parent WHERE id=1').fetchone()[0]
            start=db.execute('SELECT started FROM throttle').fetchone()[0]
            self.assertIn(lock-start,range(899,911))
        # Same source address, different account names, first 20 requests allowed to authenticate.
        for i in range(14):
            self.status(self.web,'/auth/login',401,login=f'nonexistent-{i}',password='wrong-test-only',csrf=csrf)
        self.status(self.web,'/auth/login',429,login='nonexistent-extra',password='wrong-test-only',csrf=csrf)
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            n=db.execute('SELECT n FROM throttle').fetchone()[0]
            self.assertEqual(n,21)
        print('F5.1 Passlib scrypt N=32768 r=8 p=1 verifier=PASS; five failures lock; correct password rejected; lock_seconds_about=900; IP request 21=429',flush=True)

    def test_f52_session_and_form_csrf(self):
        csrf,dev,kid,kcsrf=self.family()
        jar=next(h.cookiejar for h in self.browser.handlers if isinstance(h,urllib.request.HTTPCookieProcessor))
        cookie=next(c for c in jar if c.name=='ogk_sid')
        self.assertTrue(cookie.secure); self.assertTrue(cookie.has_nonstandard_attr('HttpOnly'))
        self.assertEqual(cookie.get_nonstandard_attr('SameSite').lower(),'lax')
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            stored,expiry=db.execute('SELECT id_hash,expires FROM session').fetchone()
            self.assertEqual(stored,hashlib.sha256(cookie.value.encode()).hexdigest())
            self.assertLessEqual(abs(expiry-cookie.expires),2)
            import time
            self.assertLessEqual(abs(expiry-int(time.time())-43200),15)
        device=dev['device_id']; forms=[('/pair',dict(child_id=1,consent='yes')),('/agent-config',dict(child_id=1,weekdays=45,weekends=60)),('/commands',dict(device_id=device,action='lock')),('/reports/1/domain-check',dict(domain='example.org')),('/reports/1/review',dict(rid='dummy',decision='declined')),('/children/create',dict(alias='Sandbox')),('/reports/1/erase',dict(confirm='Bé Demo')),('/reports/1/measure-revision',dict(device_id=device)),(f'/reports/1/devices/{device}/revoke',dict(confirm=device[:8])),('/reports/1/pause',dict(action='pause',base_version=1)),('/reports/1/tasks',dict(title='Sandbox')),('/reports/1/tasks/dummy/review',dict(decision='approve')),('/tai-khoan/totp/setup',dict(password=self.env['OGK_TEST_PASSWORD'])),('/tai-khoan/totp/confirm',dict(code='123456')),('/tai-khoan/totp/disable',dict(password=self.env['OGK_TEST_PASSWORD'],code='123456')),('/auth/logout',{})]
        for path,fields in forms:self.status(self.web,path,403,csrf='invalid',**fields)
        for path,fields in [('/child/requests',dict(kind='time')),('/child/tasks/dummy/submit',{})]:self.status(kid,path,403,csrf='invalid',**fields)
        self.web('/auth/logout',csrf=csrf)
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM session WHERE id_hash=?',(stored,)).fetchone()[0],0)
        jar.set_cookie(cookie)
        self.status(self.web,'/pair',401,child_id=1,consent='yes',csrf=csrf)
        # A valid session with an expired server deadline must also be rejected.
        self.home=self.web('/')
        panel=self.login(); csrf2=self.value(panel,'csrf')
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            db.execute('UPDATE session SET expires=0');db.commit()
        self.status(self.web,'/pair',401,child_id=1,consent='yes',csrf=csrf2)
        print('F5.2 Secure HttpOnly SameSite=Lax; session TTL=43200; invalid CSRF parent=16/16 child=2/2; logout replay=401; expired session=401',flush=True)
