import http.client
import socket
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from agent import http_proxy as p
from agent.catalog import Catalog


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        body = ('origin ' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ProxyTests(unittest.TestCase):
    def setUp(self):
        self.catalog = Catalog()
        self.rules = {'web_mode': 'standard', 'proxy_http_paths': ['example.org/games']}
        self.calls = []
        self.origin = self.make_origin()
        self.proxy = p.start(self.classify, port=0, dial=self.dial, check=self.classify_check)
        self.addCleanup(p.stop, self.proxy)
        self.port = self.proxy.server_address[1]

    def make_origin(self, context=None):
        origin = ThreadingHTTPServer(('127.0.0.1', 0), Origin)
        origin.daemon_threads = True
        if context:
            origin.socket = context.wrap_socket(origin.socket, server_side=True)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.addCleanup(origin.server_close)
        self.addCleanup(origin.shutdown)
        return origin

    def classify_check(self, host, path):
        return p.explain(self.catalog, host, path, self.rules)[0]

    def classify(self, host, path):
        self.calls.append(host)  # record domain only, no path or query
        return self.classify_check(host, path)

    def dial(self, host, port, decision):
        # Test-only injection: production dial rejects loopback/private destinations.
        origin = self.tls_origin if port == 443 else self.origin
        return socket.create_connection(origin.server_address, timeout=3)

    def request(self, url, method='GET', body=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            conn.request(method, url, body=body)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def connect_raw(self, host):
        sock = socket.create_connection(('127.0.0.1', self.port), timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode())
        header = b''
        while not header.endswith(b'\r\n\r\n'):
            data = sock.recv(1)
            if not data:
                break
            header += data
        return sock, header

    def test_http_path_block_and_allow_same_domain(self):
        self.assertEqual(self.request('http://example.org/games/level?private=1')[0], 403)
        self.assertEqual(self.request('http://example.org/learn?x=1'), (200, b'origin /learn?x=1'))
        self.assertEqual(self.calls, ['example.org', 'example.org'])

    def test_encoded_and_boundary(self):
        self.assertEqual(self.request('http://example.org/a/../%67ames')[0], 403)
        self.assertEqual(self.request('http://example.org/games2')[0], 200)
        self.assertEqual(self.request('http://sub.example.org/games')[0], 403)
        self.assertEqual(self.request('http://notexample.org/games')[0], 200)

    def test_domain_policy_and_protected_site(self):
        self.assertEqual(self.request('http://www.chess.com/')[0], 403)
        self.rules['proxy_http_paths'].append('moet.gov.vn/')
        self.assertEqual(self.request('http://moet.gov.vn/')[0], 200)
        self.rules['blocked_domains'] = ['example.org']
        self.assertEqual(self.request('http://example.org/learn')[0], 403)

    def test_policy_changes_without_restart(self):
        self.assertEqual(self.request('http://example.org/games')[0], 403)
        self.rules['proxy_http_paths'] = []
        self.assertEqual(self.request('http://example.org/games')[0], 200)

    def test_post_forwarding(self):
        self.assertEqual(self.request('http://example.org/learn', 'POST', b'abc'), (200, b'abc'))

    def test_connect_blocked_before_dial(self):
        _, header = self.connect_raw('www.chess.com')
        self.assertIn(b'403', header.split(b'\r\n')[0])

    def test_connect_tls_end_to_end(self):
        # A test-only certificate; the client verifies it, proxy never gets its key.
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        with tempfile.TemporaryDirectory() as tmp:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'example.org')])
            now = datetime.now(timezone.utc)
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                    .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
                    .not_valid_after(now+timedelta(days=1))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName('example.org')]), critical=False)
                    .sign(key, hashes.SHA256()))
            certfile, keyfile = Path(tmp)/'cert.pem', Path(tmp)/'key.pem'
            certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(certfile, keyfile)
            self.tls_origin = self.make_origin(server_context)
            sock, header = self.connect_raw('example.org')
            self.assertIn(b'200', header.split(b'\r\n')[0])
            client_context = ssl.create_default_context(cafile=str(certfile))
            with client_context.wrap_socket(sock, server_hostname='example.org') as tls:
                tls.sendall(b'GET /games HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n')
                response = b''
                while True:
                    data = tls.recv(4096)
                    if not data:
                        break
                    response += data
                self.assertIn(b'200 OK', response)
                self.assertIn(b'origin /games', response)  # HTTPS path intentionally not filtered.

    def test_policy_revokes_open_tunnel(self):
        self.tls_origin = self.origin  # only check TCP tunnel teardown, not TLS
        sock, header = self.connect_raw('example.org')
        self.assertIn(b'200', header.split(b'\r\n')[0])
        self.rules['blocked_domains'] = ['example.org']
        self.assertEqual(sock.recv(1), b'')

    def test_stop_closes_open_tunnel(self):
        self.tls_origin = self.origin
        sock, header = self.connect_raw('example.org')
        self.assertIn(b'200', header.split(b'\r\n')[0])
        p.stop(self.proxy)
        self.assertEqual(sock.recv(1), b'')
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', self.port), timeout=1)

    def test_reject_private_ip_and_invalid_port(self):
        self.assertEqual(self.request('http://127.0.0.1/')[0], 400)
        self.assertEqual(self.request('http://example.org:8080/')[0], 400)
        with patch.object(socket, 'getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.2',80))]), patch.object(socket,'socket') as dial:
            with self.assertRaises(OSError):
                p.dial_public('example.org',80,'allow')
            dial.assert_not_called()

    def test_no_proxy_listener_on_other_interface(self):
        self.assertEqual(self.proxy.server_address[0], '127.0.0.1')

    def test_parse_rule_validation(self):
        self.assertEqual(p.parse_rules('EXAMPLE.org/games/\nexample.org/games'), ['example.org/games'])
        for rule in ('https://example.org/games', 'example.org/games?q=1', '127.0.0.1/games', 'example.org/games#frag'):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                p.parse_rules(rule)
