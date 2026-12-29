import socketserver
import threading
from dnslib import EDNS0, EDNSOption, DNSRecord, RR, QTYPE, A, CNAME, PTR, RCODE, DNSError
from agent.catalog import SAFESEARCH_CNAME, SAFESEARCH_IPV4


def answer(data, classify, upstream, tcp=False, upstream_port=53):
    req = DNSRecord.parse(data)
    name = str(req.q.qname).lower().rstrip(".")
    reply = req.reply()
    if req.q.qtype == QTYPE.PTR and name == "1.0.0.127.in-addr.arpa":
        reply.add_answer(RR(req.q.qname, QTYPE.PTR, rdata=PTR("localhost."), ttl=60))
        return reply.pack()
    # Reserved test name lets the operator prove a Windows lookup reached OGK.
    if name == "duong-dns.ogk.test":
        if req.q.qtype in (QTYPE.A, QTYPE.ANY):
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("192.0.2.53"), ttl=0))
        return reply.pack()
    choice = classify(name)
    if choice == "block":
        reply.header.rcode = RCODE.NXDOMAIN
        if any(rr.rtype==QTYPE.OPT for rr in req.ar):
            # RFC 8914: EDE info-code 15 ("Blocked"). Only report it to EDNS clients.
            reply.add_ar(EDNS0(udp_len=1232,opts=[EDNSOption(15,b"\x00\x0fOGK policy")]))
    elif choice == "safesearch":
        if name in SAFESEARCH_CNAME:
            target = SAFESEARCH_CNAME[name]
            if req.q.qtype in (QTYPE.A, QTYPE.AAAA, QTYPE.CNAME, QTYPE.ANY):
                reply.add_answer(RR(req.q.qname, QTYPE.CNAME, rdata=CNAME(target + "."), ttl=60))
                if req.q.qtype in (QTYPE.A, QTYPE.AAAA, QTYPE.ANY):
                    try:
                        sub = DNSRecord.question(target, QTYPE[req.q.qtype])
                        sub_got = DNSRecord.parse(sub.send(upstream, upstream_port, tcp=tcp, timeout=2, ipv6=":" in upstream))
                        for rr in sub_got.rr:
                            if rr.rtype in (QTYPE.A, QTYPE.AAAA, QTYPE.CNAME):
                                reply.add_answer(rr)
                    except (OSError, ValueError, DNSError):
                        pass
        elif req.q.qtype in (QTYPE.A, QTYPE.ANY):
            ip = SAFESEARCH_IPV4.get(name, "216.239.38.120")
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A(ip), ttl=60))
    else:
        try:
            result = req.send(upstream,upstream_port,tcp=tcp,timeout=2,ipv6=":" in upstream)
            got = DNSRecord.parse(result)
            if got.header.id == req.header.id and got.q == req.q and got.header.qr:
                if choice == "temporary_allow":
                    # An address granted only during a pause expires at this lookup.
                    for rr in got.rr + got.auth + got.ar:
                        if rr.rtype != QTYPE.OPT:
                            rr.ttl = 0
                    return got.pack()
                return result
        except (OSError, ValueError, DNSError):
            pass
        reply.header.rcode = RCODE.SERVFAIL
    return reply.pack()


def start(classify, upstream, port, upstream_port=53):
    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            try:
                result = answer(data,classify,upstream,upstream_port=upstream_port)
            except (DNSError, ValueError, IndexError):
                return
            sock.sendto(result,self.client_address)

    class TCP(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(3)
            try:
                while True:
                    header = self.rfile.read(2)
                    if len(header) != 2:
                        return
                    length = int.from_bytes(header, "big")
                    data = self.rfile.read(length)
                    if len(data) != length or not length:
                        return
                    result = answer(data, classify, upstream, True, upstream_port)
                    self.wfile.write(len(result).to_bytes(2,"big")+result)
            except (OSError, DNSError, ValueError, IndexError):
                return

    servers = []
    try:
        for cls, handler in [(socketserver.ThreadingUDPServer,UDP),(socketserver.ThreadingTCPServer,TCP)]:
            port_to_bind = servers[0].server_address[1] if servers else port
            srv = cls(("127.0.0.1",port_to_bind),handler)
            srv.daemon_threads = True
            threading.Thread(target=srv.serve_forever,daemon=True).start()
            servers.append(srv)
    except OSError:
        stop(servers)
        raise
    return servers


def stop(servers):
    for srv in servers:
        srv.shutdown()
        srv.server_close()
