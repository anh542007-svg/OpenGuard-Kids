"""Verify password format and migration without touching real accounts."""
import hashlib
import os
import re
import sqlite3
import time
import unittest
from contextlib import closing
from urllib.error import HTTPError

from passlib.hash import scrypt
from server.db import password_hash, verify_password, legacy_password_verifier
import test_step2 as lab


class PasswordFormat(unittest.TestCase):
    def test_passlib_format_and_legacy_compatibility(self):
        password = 'mat-khau-thu-nghiem-\u0111'
        salt = os.urandom(16).hex()
        new = password_hash(password, salt)
        self.assertTrue(new.startswith('$scrypt$ln=15,r=8,p=1$'))
        self.assertEqual(scrypt.from_string(new).salt, bytes.fromhex(salt))
        self.assertTrue(scrypt.verify(password, new))
        self.assertTrue(verify_password(password, salt, new))
        self.assertFalse(verify_password('wrong-password', salt, new))
        self.assertNotEqual(new, password_hash(password, os.urandom(16).hex()))
        old = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=32768,
                             r=8, p=1, maxmem=64*1024*1024).hex()
        self.assertTrue(legacy_password_verifier(old))
        self.assertTrue(verify_password(password, salt, old))
        self.assertFalse(verify_password('wrong-password', salt, old))
        self.assertFalse(verify_password(password, salt, '$scrypt$broken'))
        print('F51_PASSLIB_FORMAT_AND_LEGACY=PASS', flush=True)


class PasswordUpgrade(unittest.TestCase):
    setUp = lab.LabFlow.setUp
    stop = staticmethod(lab.LabFlow.stop)
    web = lab.LabFlow.web
    value = lab.LabFlow.value
    login = lab.LabFlow.login

    def stored(self):
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
            return db.execute('SELECT salt,verifier FROM parent WHERE id=1').fetchone()

    def set_legacy(self):
        salt = os.urandom(16).hex()
        old = hashlib.scrypt(self.env['OGK_TEST_PASSWORD'].encode(), salt=bytes.fromhex(salt),
                             n=32768, r=8, p=1, maxmem=64*1024*1024).hex()
        with closing(sqlite3.connect(self.data/'server.sqlite3')) as db, db:
            db.execute('UPDATE parent SET salt=?,verifier=? WHERE id=1', (salt, old))
        return salt, old

    def sign_in(self, password, code=''):
        csrf = self.value(self.web('/'), 'csrf')
        return self.web('/auth/login', login='phuhuynh', password=password,
                        csrf=csrf, second_factor=code)

    def test_upgrade_only_after_successful_login(self):
        old = self.set_legacy()
        with self.assertRaises(HTTPError) as err:
            self.sign_in('wrong-password')
        self.assertEqual(err.exception.code,401)
        self.assertEqual(self.stored(),old)
        page = self.sign_in(self.env['OGK_TEST_PASSWORD'])
        new = self.stored()
        self.assertNotEqual(new[0],old[0])
        self.assertTrue(scrypt.verify(self.env['OGK_TEST_PASSWORD'],new[1]))
        self.web('/auth/logout',csrf=self.value(page,'csrf'))
        self.sign_in(self.env['OGK_TEST_PASSWORD'])
        self.assertEqual(self.stored(),new)
        print('F51_LOGIN_MIGRATION=PASS; WRONG_PASSWORD_UNCHANGED=PASS; SECOND_LOGIN=PASS',flush=True)

    def test_upgrade_requires_valid_second_factor(self):
        from server.mfa import totp
        pw = self.env['OGK_TEST_PASSWORD']
        csrf = self.value(self.login(),'csrf')
        setup = self.web('/tai-khoan/totp/setup',csrf=csrf,password=pw)
        secret = re.search(r'>\s*([A-Z2-7]{32})\s*</code>',setup)[1]
        page = self.web('/tai-khoan/totp/confirm',csrf=csrf,code=totp(secret,int(time.time())//30))
        recovery = re.search(r'<code>([A-F0-9]{4}(?:-[A-F0-9]{4}){3})</code>',page)[1]
        self.web('/auth/logout',csrf=csrf)
        old = self.set_legacy()
        with self.assertRaises(HTTPError) as err:
            self.sign_in(pw,'invalid')
        self.assertEqual(err.exception.code,401)
        self.assertEqual(self.stored(),old)
        page = self.sign_in(pw,recovery)
        self.assertTrue(scrypt.verify(pw,self.stored()[1]))
        # Reauthentication uses the new hash, too.
        csrf = self.value(page,'csrf')
        with self.assertRaises(HTTPError) as err:
            self.web('/tai-khoan/totp/disable',csrf=csrf,password='wrong-password',code=recovery)
        self.assertEqual(err.exception.code,403)
        print('F51_MFA_MIGRATION=PASS; INVALID_FACTOR_UNCHANGED=PASS; REAUTH_WRONG_PASSWORD_REJECTED=PASS',flush=True)
