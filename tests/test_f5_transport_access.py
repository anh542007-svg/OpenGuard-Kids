"""F5.3–F5.6: isolated temporary HTTPS lab; no production data."""
import base64, hashlib, http.cookiejar, os, re, socket, sqlite3, ssl, time, unittest, urllib.error, urllib.parse, urllib.request, warnings
from contextlib import closing
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
from agent.probe import LabClient, verify
from server.privacy import cipher, seal, reveal
from server.db import password_hash
import test_step2

class SecurityAcceptance(unittest.TestCase):
    setUp=test_step2.LabFlow.setUp
    stop=staticmethod(test_step2.LabFlow.stop)
    web=test_step2.LabFlow.web
    value=test_step2.LabFlow.value
    login=test_step2.LabFlow.login
    pair=test_step2.LabFlow.pair
    family=test_step2.LabFlow.family

    def status(self, fn, path, expected, **fields):
        with self.assertRaises(urllib.error.HTTPError) as e: fn(path, **fields)
        self.assertEqual(e.exception.code,expected,path)

    def browser_for(self,login,password):
        opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),urllib.request.HTTPSHandler(context=self.client.context))
        def web(path,**fields):
            with opener.open(self.url+path,urllib.parse.urlencode(fields).encode() if fields else None,timeout=5) as r: return r.read().decode()
        return web,web('/auth/login',login=login,password=password,csrf=self.value(web('/'),'csrf'))

    def test_f53_tls_and_pin(self):
        cert=self.data/'localhost.pem'
        def handshake(version):
            ctx=ssl.create_default_context(cafile=str(cert));ctx.set_ciphers('DEFAULT:@SECLEVEL=0');ctx.minimum_version=ctx.maximum_version=version
            with socket.create_connection(('127.0.0.1',self.port),timeout=5) as raw:
                with ctx.wrap_socket(raw,server_hostname='127.0.0.1') as tls:return tls.version()
        self.assertEqual(handshake(ssl.TLSVersion.TLSv1_2),'TLSv1.2')
        self.assertEqual(handshake(ssl.TLSVersion.TLSv1_3),'TLSv1.3')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',DeprecationWarning)
            for v in (ssl.TLSVersion.TLSv1,ssl.TLSVersion.TLSv1_1):
                with self.assertRaises(ssl.SSLError):handshake(v)
        d=self.client.request('/enroll',dict(code=self.pair(self.login()),fingerprint='a'*64))
        self.assertEqual(verify(self.client.request('/policy',token=d['access_token']),d)['device_id'],d['device_id'])
        wrong=LabClient(cert,self.port);wrong.pin=bytes(32)
        with self.assertRaisesRegex(ssl.SSLError,'Sai dấu vân tay'):wrong.request('/policy',token=d['access_token'])
        print('F5.3 TLS1.2=PASS TLS1.3=PASS TLS1.0/1.1=REJECTED correct_pin=PASS wrong_pin=REJECTED',flush=True)

    def test_f54_tokens(self):
        csrf,d,kid,_=self.family(); other=self.client.request('/enroll',dict(code=self.pair(self.web('/')),fingerprint='b'*64))
        refresh=lambda dev,token:self.client.request('/auth/refresh',dict(device_id=dev,refresh_token=token))
        get=lambda token:self.client.request('/policy',token=token)
        self.assertEqual(d['expires_in'],900)
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            a,until,r,ru,fp=db.execute('SELECT access_hash,access_until,refresh_hash,refresh_until,fingerprint_hash FROM device WHERE id=?',(d['device_id'],)).fetchone()
            self.assertEqual((a,r,fp),tuple(hashlib.sha256(x.encode()).hexdigest() for x in (d['access_token'],d['refresh_token'],'e'*64)))
            self.assertAlmostEqual(until-time.time(),900,delta=10);self.assertAlmostEqual(ru-time.time(),2592000,delta=10)
            db.execute('UPDATE device SET access_until=0 WHERE id=?',(d['device_id'],));db.commit()
        with self.assertRaisesRegex(ValueError,'401'):get(d['access_token'])
        with self.assertRaisesRegex(ValueError,'401'):refresh(other['device_id'],d['refresh_token'])
        n=refresh(d['device_id'],d['refresh_token']);self.assertEqual(verify(get(n['access_token']),d)['device_id'],d['device_id'])
        with self.assertRaisesRegex(ValueError,'401'):refresh(d['device_id'],d['refresh_token'])
        with self.assertRaisesRegex(ValueError,'401'):get(d['access_token'])
        self.web('/reports/1/devices/'+d['device_id']+'/revoke',csrf=csrf,confirm=d['device_id'][:8])
        with self.assertRaisesRegex(ValueError,'401'):get(n['access_token'])
        with self.assertRaisesRegex(ValueError,'401'):refresh(d['device_id'],n['refresh_token'])
        self.assertTrue(self.client.request('/device/wipe-status',{},n['refresh_token'])['wipe']);self.status(kid,'/child/report',401)
        self.assertEqual(verify(get(other['access_token']),other)['device_id'],other['device_id'])
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            self.assertEqual(db.execute('SELECT access_until,refresh_until FROM device WHERE id=?',(d['device_id'],)).fetchone(),(0,0))
            self.assertEqual(db.execute('SELECT count(*) FROM wipe_receipt WHERE secret_hash=?',(hashlib.sha256(n['refresh_token'].encode()).hexdigest(),)).fetchone()[0],1)
            db.execute('UPDATE device SET refresh_until=0 WHERE id=?',(other['device_id'],));db.commit()
        with self.assertRaisesRegex(ValueError,'401'):refresh(other['device_id'],other['refresh_token'])
        print('F5.4 access_TTL=900 refresh_TTL=2592000 hashed_credentials=3/3 wrong_device=401 expired_access=401 rotation=PASS old_tokens=401 revoked_access_refresh=401 wipe_receipt=PASS sibling=PASS expired_refresh=401',flush=True)

    def test_f55_encryption(self):
        csrf,d,*_=self.family();self.web('/reports/1/tasks',csrf=csrf,title='Synthetic confidential task')
        p=self.web('/tai-khoan/totp/setup',csrf=csrf,password=self.env['OGK_TEST_PASSWORD']); secret=re.search(r'>(([A-Z2-7]){32})</code>',p)[1]
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            rows=[(db.execute(q).fetchone()[0],f,v) for q,f,v in [('SELECT alias FROM child WHERE id=1','alias','Bé Demo'),('SELECT ip FROM audit LIMIT 1','ip','127.0.0.1'),('SELECT title FROM family_task','task','Synthetic confidential task'),('SELECT secret FROM two_factor','totp',secret)]]
        with patch.dict(os.environ,{'OGK_DATA_KEY':self.env['OGK_DATA_KEY']}):
            cipher.cache_clear();self.addCleanup(cipher.cache_clear)
            for s,f,v in rows:
                self.assertTrue(s.startswith('gcm.'));self.assertNotIn(v,s);self.assertEqual(reveal(s,f),v)
                with self.assertRaises(InvalidTag):reveal(s,'wrong-field')
                b=bytearray(base64.b64decode(s[4:]));b[-1]^=1
                with self.assertRaises(InvalidTag):reveal('gcm.'+base64.b64encode(b).decode(),f)
            self.assertNotEqual(base64.b64decode(seal('sample','alias')[4:])[:12],base64.b64decode(seal('sample','alias')[4:])[:12])
            with patch.dict(os.environ,{'OGK_DATA_KEY':base64.b64encode(os.urandom(32)).decode()}):
                cipher.cache_clear()
                for s,f,_ in rows:
                    with self.assertRaises(InvalidTag):reveal(s,f)
        print('F5.5 AES-GCM stored_fields=4/4 decrypt=4/4 altered_ciphertext_rejected=4/4 wrong_field_rejected=4/4 wrong_key_rejected=4/4 nonce_distinct=PASS env_key=PASS DPAPI=SOURCE_REVIEW_ONLY',flush=True)

    def test_f56_ownership(self):
        csrf,d,kid,kcsrf=self.family(); pw='sandbox-only-parent'; apw='sandbox-only-admin'
        with patch.dict(os.environ,{'OGK_DATA_KEY':self.env['OGK_DATA_KEY']}):
            cipher.cache_clear();self.addCleanup(cipher.cache_clear);alias=seal('Foreign synthetic child','alias')
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            for i,login,password,role in [(8,'other',pw,'parent'),(9,'maint',apw,'admin')]:
                salt=os.urandom(16).hex();db.execute('INSERT INTO parent(id,login,salt,verifier,role) VALUES(?,?,?,?,?)',(i,login,salt,password_hash(password,salt),role))
            policy=db.execute('SELECT policy FROM child WHERE id=1').fetchone()[0];db.execute('INSERT INTO child(id,parent_id,alias,policy) VALUES(81,8,?,?)',(alias,policy));db.commit()
        foreign,page=self.browser_for('other',pw);fc=self.value(page,'csrf');code=re.search(r'<output>([A-Z0-9]{8})</output>',foreign('/pair',child_id=81,csrf=fc,consent='yes'))[1]
        fd=self.client.request('/enroll',dict(code=code,fingerprint='f'*64));fid=fd['device_id'];self.client.request('/device/time-request',{},fd['access_token']);foreign('/reports/81/tasks',csrf=fc,title='Foreign task')
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            rid=db.execute('SELECT id FROM child_request WHERE device_id=?',(fid,)).fetchone()[0];tid=db.execute('SELECT id FROM family_task WHERE child_id=81').fetchone()[0]
        self.assertIn('Foreign synthetic child',foreign('/reports/81'));self.assertNotIn('Foreign synthetic child',self.web('/'))
        cases=[('/reports/81',{}),('/reports/81/csv',{}),('/pair',dict(child_id=81,consent='yes')),('/agent-config',dict(child_id=81,weekdays=10,weekends=10)),('/commands',dict(device_id=fid,action='lock')),('/reports/81/domain-check',dict(domain='example.org')),('/reports/81/review',dict(rid=rid,decision='approved')),('/reports/81/erase',dict(confirm='Foreign synthetic child')),('/reports/81/measure-revision',dict(device_id=fid)),('/reports/81/devices/'+fid+'/revoke',dict(confirm=fid[:8])),('/reports/81/pause',dict(action='pause',base_version=1)),('/reports/81/tasks',dict(title='unauthorized')),('/reports/81/tasks/'+tid+'/review',dict(decision='cancel')),('/reports/1/review',dict(rid=rid,decision='approved')),('/reports/1/devices/'+fid+'/revoke',dict(confirm=fid[:8])),('/reports/1/tasks/'+tid+'/review',dict(decision='cancel'))]
        for path,fields in cases:self.status(self.web,path,404,**(dict(fields,csrf=csrf) if fields else {}))
        self.status(foreign,'/reports/1',404);self.status(foreign,'/commands',404,csrf=fc,device_id=d['device_id'],action='lock')
        self.status(kid,'/reports/1',401);self.status(kid,'/commands',401,csrf=kcsrf,device_id=d['device_id'],action='lock');self.status(kid,'/child/tasks/'+tid+'/submit',404,csrf=kcsrf)
        maint,page=self.browser_for('maint',apw);self.assertIn('Trạng thái dịch vụ',page);ac=self.value(page,'csrf');self.status(maint,'/reports/1',403);self.status(maint,'/reports/81/csv',403);self.status(maint,'/commands',403,csrf=ac,device_id=d['device_id'],action='lock')
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            self.assertEqual(db.execute('SELECT version FROM child WHERE id=81').fetchone()[0],1);self.assertEqual(db.execute('SELECT result FROM child_request WHERE id=?',(rid,)).fetchone()[0],'pending');self.assertEqual(db.execute('SELECT state FROM family_task WHERE id=?',(tid,)).fetchone()[0],'open');self.assertEqual(db.execute('SELECT count(*) FROM pending').fetchone()[0],0)
        print('F5.6 cross_parent_rejected=18/18 child_role_rejected=3/3 admin_role_rejected=3/3 foreign_state_unchanged=PASS',flush=True)
