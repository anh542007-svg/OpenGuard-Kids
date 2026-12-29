import unittest

from dnslib import DNSRecord, RCODE
from agent import dns
from agent.catalog import Catalog


class WebRoute(unittest.TestCase):
    def setUp(self):
        self.mode = "standard"
        catalog = Catalog()
        # A predictable upstream makes a forwarded answer distinct from NXDOMAIN.
        upstream = dns.start(lambda _: "safesearch", "127.0.0.1", 0)
        self.addCleanup(dns.stop, upstream)
        service = dns.start(lambda name: catalog.decide(name, {"web_mode": self.mode}),
                            "127.0.0.1", 0, upstream[0].server_address[1])
        self.addCleanup(dns.stop, service)
        self.port = service[0].server_address[1]
        self.assertEqual(self.port, service[1].server_address[1])

    def ask(self, name, tcp=False, kind="A"):
        req = DNSRecord.question(name, kind)
        return DNSRecord.parse(req.send("127.0.0.1", self.port, tcp=tcp, timeout=3))

    def test_switch_modes_on_same_running_resolver(self):
        cases = [
            ("www.chess.com", (False, False, False)),
            ("example.com", (True, False, False)),
            ("www.youtube.com", (True, True, False)),
            ("www.khanacademy.org", (True, True, True)),
        ]
        for i, mode in enumerate(("standard", "review", "study")):
            self.mode = mode
            for name, expected in cases:
                for tcp in (False, True):
                    with self.subTest(mode=mode, name=name, tcp=tcp):
                        answer = self.ask(name, tcp)
                        self.assertEqual(answer.header.rcode, RCODE.NOERROR if expected[i] else RCODE.NXDOMAIN)
                        self.assertEqual(bool(answer.rr), expected[i])

    def test_browser_query_types_and_system_canary(self):
        self.mode = "study"
        for kind in ("A", "AAAA", "HTTPS"):
            self.assertEqual(self.ask("www.chess.com", kind=kind).header.rcode, RCODE.NXDOMAIN)
        answer = self.ask("duong-dns.ogk.test")
        self.assertEqual([(str(rr.rdata), rr.ttl) for rr in answer.rr], [("192.0.2.53", 0)])
        self.assertFalse(self.ask("duong-dns.ogk.test", kind="AAAA").rr)
