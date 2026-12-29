"""Optional loopback forward proxy. HTTP path rules; HTTPS CONNECT without TLS inspection.
No browsing history, request targets, headers or bodies are written to disk.
"""
import http.client
import ipaddress
import posixpath
import re
import select
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

PORT = 18744
MAX_BODY = 8 * 1024 * 1024
HOP = {'connection', 'proxy-connection', 'keep-alive', 'proxy-authenticate',
       'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade'}


def domain(value):
    name = value.rstrip('.').encode('idna').decode('ascii').lower()
    if len(name) > 253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', name):
        raise ValueError('Cần tên miền hợp lệ, không dùng địa chỉ IP')
    return name


def canonical_path(value):
    # Match path segments, not the query or fragment; canonicalize dot segments.
    for _ in range(4):
        decoded = unquote(value, errors='strict')
        if decoded == value:
            break
        value = decoded
    if '%' in value or '\\' in value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Đường dẫn không hỗ trợ')
    return posixpath.normpath('/' + value.lstrip('/')).rstrip('/') or '/'


def parse_rules(raw):
    """One administrator-selected domain/path prefix per line, never URL history."""
    rules = set()
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        host, sep, path = line.partition('/')
        if not sep or not re.fullmatch(r'[A-Za-z0-9._~/\-]*', path) or len(line) > 512:
            raise ValueError('Mỗi dòng cần tên-miền/đường-dẫn, không có query hoặc scheme')
        rules.add(domain(host) + canonical_path('/' + path))
    if len(rules) > 32:
        raise ValueError('Tối đa 32 quy tắc đường dẫn')
    return sorted(rules)


def path_blocked(host, path, rules):
    path = canonical_path(path)
    for rule in rules:
        name, _, prefix = rule.partition('/')
        prefix = '/' + prefix
        if (host == name or host.endswith('.' + name)) and (
                prefix == '/' or path == prefix or path.startswith(prefix + '/')):
            return True
    return False


def explain(catalog, host, path, rules):
    """Use the same domain policy as DNS; optionally add an HTTP path rule."""
    decision, reason = catalog.explain(host, rules)
    if path is not None and decision != 'block' and not catalog.is_protected(host):
        if path_blocked(host, path, rules.get('proxy_http_paths', [])):
            return 'block', 'Quy tắc đường dẫn HTTP của gia đình.'
    return decision, reason


def dial_public(host, port, decision):
    # Resolve once and connect to the validated numeric endpoint, not the name
    # again. Never expose local/LAN services through this process running as SYSTEM.
    from agent.catalog import SAFESEARCH_CNAME, SAFESEARCH_IPV4
    if decision == 'safesearch':
        target = SAFESEARCH_IPV4.get(host) or SAFESEARCH_CNAME.get(host) or '216.239.38.120'
    else:
        target = host
    entries = socket.getaddrinfo(target, port, type=socket.SOCK_STREAM)
    last = None
    for family, kind, proto, _, address in entries:
        ip = ipaddress.ip_address(address[0])
        if not ip.is_global or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            continue
        conn = socket.socket(family, kind, proto)
        conn.settimeout(6)
        try:
            conn.connect(address)
            return conn
        except OSError as exc:
            last = exc
            conn.close()
    raise OSError('Không kết nối được đích Internet công khai') from last


def header_skip(headers):
    result = set(HOP)
    for value in headers.get_all('Connection', []):
        result.update(x.strip().lower() for x in value.split(','))
    return result


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    rbufsize = 0  # do not consume tunnel bytes ahead of the CONNECT headers
    timeout = 8
    server_version = 'OGK-Proxy'
    sys_version = ''

    def log_message(self, *args):
        pass  # BaseHTTPRequestHandler would otherwise log full URLs.

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (OSError, ValueError, http.client.HTTPException):
            self.close_connection = True

    def reply(self, code, message):
        body = (message + '\n').encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        # Never echo the request or path in an error page or logs.
        self.reply(code, 'OGK: Yeu cau proxy khong hop le.')

    def decision(self, host, path=None):
        if self.server.stopping.is_set():
            self.reply(503, 'OGK: Proxy dang dung.')
            return None
        choice = self.server.classify(host, path)
        if choice == 'block':
            self.reply(403, 'OGK: Bi chan theo chinh sach gia dinh.')
            return None
        if choice not in ('allow', 'temporary_allow', 'safesearch'):
            self.reply(503, 'OGK: Proxy chua san sang.')
            return None
        return choice

    def do_CONNECT(self):
        match = re.fullmatch(r'([^:/?#@]+):443', self.path)
        try:
            host = domain(match.group(1)) if match else None
        except (ValueError, UnicodeError):
            host = None
        if not host or self.headers.get('Transfer-Encoding') or self.headers.get_all('Content-Length', []) not in ([], ['0']):
            self.reply(400, 'OGK: CONNECT chi ho tro ten mien va cong 443.')
            return
        choice = self.decision(host)
        if choice is None:
            return
        try:
            upstream = self.server.dial(host, 443, choice)
        except OSError:
            self.reply(502, 'OGK: Khong ket noi duoc website.')
            return
        with upstream:
            self.send_response(200, 'Connection Established')
            self.end_headers()
            sockets = (self.connection, upstream)
            while not self.server.stopping.is_set():
                # A policy update or lost Tray invalidates existing tunnels too.
                if self.server.check and self.server.check(host, None) != choice:
                    return
                readable, _, _ = select.select(sockets, [], [], 1)
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    dest = upstream if source is self.connection else self.connection
                    dest.sendall(data)

    def forward(self):
        try:
            target = urlsplit(self.path)
            if (target.scheme.lower() != 'http' or not target.hostname or target.username is not None
                    or target.password is not None or target.port not in (None, 80) or target.fragment):
                raise ValueError()
            host = domain(target.hostname)
            path = target.path or '/'
            canonical_path(path)
            lengths = self.headers.get_all('Content-Length', [])
            if self.headers.get('Transfer-Encoding') or len(lengths) > 1 or self.headers.get('Expect'):
                raise ValueError()
            if lengths and not re.fullmatch(r'[0-9]{1,10}', lengths[0]):
                raise ValueError()
            size = int(lengths[0]) if lengths else 0
            if size > MAX_BODY:
                self.reply(413, 'OGK: Du lieu gui qua proxy qua lon.')
                return
        except (ValueError, UnicodeError):
            self.reply(400, 'OGK: Proxy chi ho tro HTTP cong 80 va ten mien hop le.')
            return
        choice = self.decision(host, path)
        if choice is None:
            return
        origin = http.client.HTTPConnection(host, 80, timeout=6)
        responded = False
        try:
            chunks = bytearray()
            while len(chunks) < size:
                chunk = self.rfile.read(min(65536, size - len(chunks)))
                if not chunk:
                    return
                chunks.extend(chunk)
            body = bytes(chunks) if size else None
            origin.sock = self.server.dial(host, 80, choice)
            skip = header_skip(self.headers) | {'host', 'content-length'}
            headers = {key: value for key, value in self.headers.items() if key.lower() not in skip}
            headers.update(Host=host, Connection='close')
            if lengths:
                headers['Content-Length'] = str(size)
            origin.request(self.command, path + ('?' + target.query if target.query else ''), body, headers)
            response = origin.getresponse()
            with response:
                self.send_response(response.status)
                skip = header_skip(response.headers) | {'content-length', 'server', 'date'}
                for key, value in response.getheaders():
                    if key.lower() not in skip:
                        self.send_header(key, value)
                if response.length is not None and self.command != 'HEAD':
                    self.send_header('Content-Length', str(response.length))
                elif self.command == 'HEAD' and (length := response.getheader('Content-Length')) and length.isdigit():
                    self.send_header('Content-Length', length)
                self.send_header('Connection', 'close')
                self.end_headers()
                responded = True
                if self.command != 'HEAD':
                    while not self.server.stopping.is_set():
                        data = response.read(65536)
                        if not data:
                            break
                        self.wfile.write(data)
        except (OSError, ValueError, http.client.HTTPException):
            if not responded:
                self.reply(502, 'OGK: Khong ket noi duoc website.')
        finally:
            origin.close()

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = forward


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 32

    def __init__(self, port, classify, dial, check):
        self.classify = classify
        self.dial = dial
        self.check = check
        self.stopping = threading.Event()
        self.slots = threading.BoundedSemaphore(32)
        self.active = set()
        self.active_lock = threading.Lock()
        super().__init__(('127.0.0.1', port), ProxyHandler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        with self.active_lock:
            self.active.add(request)
        try:
            super().process_request(request, address)
        except BaseException:
            self.release_request(request)
            raise

    def release_request(self, request):
        with self.active_lock:
            self.active.discard(request)
        self.slots.release()

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.release_request(request)

    def handle_error(self, request, client_address):
        pass  # no tracebacks with request data


def start(classify, port=PORT, dial=dial_public, check=None):
    server = ProxyServer(port, classify, dial, check)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .2}, daemon=True)
    thread.start()
    return server


def stop(server):
    if server is None:
        return
    server.stopping.set()
    server.shutdown()
    with server.active_lock:
        for client in list(server.active):
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    server.server_close()
