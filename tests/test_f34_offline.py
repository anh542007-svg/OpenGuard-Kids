"""Exercise actual HTTPS erasure with an offline cache and restart/retry of wipe."""
import hashlib
import sqlite3
import threading
from contextlib import closing
from unittest import TestCase
from unittest.mock import patch
import test_step2 as lab


class OfflineErasure(TestCase):
    setUp = lab.LabFlow.setUp
    stop = staticmethod(lab.LabFlow.stop)
    web = lab.LabFlow.web
    value = lab.LabFlow.value
    login = lab.LabFlow.login
    pair = lab.LabFlow.pair

    def test_offline_delete_reconnect_and_retry_ack(self):
        from agent import runtime
        from agent.erase import finish
        panel = self.login()
        csrf = self.value(panel, 'csrf')
        device = self.client.request('/enroll', {'code': self.pair(panel), 'fingerprint': 'a'*64})
        folder = self.data / 'offline-agent'
        folder.mkdir()
        (folder/'tls.pem').write_bytes((self.data/'localhost.pem').read_bytes())
        (folder/'identity.bin').write_bytes(b'protected-fixture')
        (folder/'tray.token').write_text('fixture')
        cache = runtime.Cache(folder/'cache.db')
        with cache.db:
            cache.put('state', {'used': 12})
        cache.db.close()
        identity = dict(device, server_port=self.port, server_host='127.0.0.1')
        # Device is offline: only parent communicates with server, cache stays intact.
        self.web('/reports/1/erase', csrf=csrf, confirm='Bé Demo')
        secret_hash = hashlib.sha256(device['refresh_token'].encode()).hexdigest()
        def pending():
            with closing(sqlite3.connect(self.data/'server.sqlite3')) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM child WHERE id=1').fetchone()[0], 0)
                return db.execute('SELECT count(*) FROM wipe_receipt WHERE secret_hash=?', (secret_hash,)).fetchone()[0]
        self.assertEqual(pending(), 1)
        self.assertTrue((folder/'cache.db').exists())
        # Reconnect through the real Runtime.sync revocation branch, not a synthetic ACK.
        core = runtime.Runtime.__new__(runtime.Runtime)
        core.identity, core.directory, core.client = identity, folder, self.client
        core.policy, core.state, core.stop = {'version': 1}, {'used': 12}, threading.Event()
        core.erasing = False
        core.sync()
        self.assertTrue(core.stop.is_set())
        self.assertTrue(core.erasing)
        self.assertTrue((folder/'wipe.bin').exists())
        with patch('agent.runtime.unprotect', return_value=identity):
            # Simulate connectivity failing after deletion but before acknowledgement.
            with patch('agent.erase.LabClient.request', side_effect=OSError('offline')):
                with self.assertRaises(OSError):
                    finish(folder)
            self.assertFalse((folder/'cache.db').exists())
            self.assertFalse((folder/'identity.bin').exists())
            self.assertTrue((folder/'wipe.bin').exists())
            self.assertEqual(pending(), 1)
            self.assertTrue(finish(folder))
            self.assertFalse((folder/'wipe.bin').exists())
        self.assertEqual(pending(), 0)
