"""Unit and integration tests for the unified OGK Launcher (LAN discovery, seed, web scripts, DNS-70 test)."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from agent import dns
from agent.catalog import Catalog
import launcher

ROOT = Path(__file__).resolve().parents[1]


class LauncherUpgradeTests(unittest.TestCase):
    def test_default_data_directory_matches_web_session_step3(self):
        with patch.dict(os.environ, {"LOCALAPPDATA": r"C:\Users\kid\AppData\Local"}):
            default_dir = Path(launcher.default_data_directory())
        self.assertEqual(default_dir.name, "OGK-Step3")

    def test_discovery_payload_validation_and_udp_roundtrip(self):
        valid_sha = "84e0a81db521976adea0b3fe88711af200d8fec1c526e9e09fb6636951bfe6e7"
        payload = launcher.build_discovery_payload("192.168.1.25", 8444, valid_sha, hostname="MAY-PH")
        parsed = launcher.parse_discovery_payload(payload)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["host"], "192.168.1.25")
        self.assertEqual(parsed["port"], 8444)
        self.assertEqual(parsed["sha256"], valid_sha)
        self.assertEqual(parsed["hostname"], "MAY-PH")

        # Reject public IP, loopback, wrong port, or malformed SHA-256
        for bad_host, bad_port, bad_sha in (
            ("8.8.8.8", 8444, valid_sha),
            ("127.0.0.1", 8444, valid_sha),
            ("169.254.10.20", 8444, valid_sha),
            ("192.168.1.25", 8443, valid_sha),
            ("192.168.1.25", 8444, "abc123"),
        ):
            with self.assertRaises(ValueError):
                launcher.build_discovery_payload(bad_host, bad_port, bad_sha)

        self.assertIsNone(launcher.parse_discovery_payload(b"not-json"))
        self.assertIsNone(
            launcher.parse_discovery_payload(
                json.dumps({"magic": "OGK-SERVER-V1", "host": "8.8.8.8", "port": 8444, "sha256": valid_sha}).encode()
            )
        )

        # Real UDP responder + scanner round-trip on ephemeral port
        responder = launcher.LanDiscoveryResponder()
        try:
            udp_port = responder.start("192.168.56.1", 8444, valid_sha, port_udp=0, hostname="PH-TEST")
            self.assertGreater(udp_port, 0)
            with patch.object(launcher, "list_lan_ipv4_candidates", return_value=[]):
                found = launcher.discover_lan_servers(timeout=0.6, port_udp=udp_port)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["host"], "192.168.56.1")
            self.assertEqual(found[0]["sha256"], valid_sha)
            self.assertEqual(found[0]["hostname"], "PH-TEST")
        finally:
            responder.stop()

    def test_ensure_web_filter_scripts_preserves_exact_sha256_and_tray_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = launcher.ensure_web_filter_scripts(tmp)
            self.assertTrue(written["13-loc-web.cmd"].is_file())
            self.assertTrue(written["14-khoi-phuc-dns.cmd"].is_file())
            ps_bytes = written["lab/web-session.ps1"].read_bytes()
            norm = ps_bytes.removeprefix(b"\xef\xbb\xbf").replace(b"\r\n", b"\n").rstrip(b"\n")
            self.assertEqual(
                hashlib.sha256(norm).hexdigest(),
                "8bb17fbfe3470df1bd7cd02bd7f058327b7bad9620fd051d6c84a33143f838e6",
            )

            # Verify Tray.start_web_session falls back to directory/13-loc-web.cmd when ROOT lacks it
            from agent import tray
            dummy_tray = object.__new__(tray.Tray)
            dummy_tray.auto_web_pending = True
            dummy_tray.web_launch = None
            dummy_tray.note = MagicMock()
            dummy_tray.directory = Path(tmp)
            dummy_tray.web_error = ""
            launched = []
            empty_root = Path(tmp) / "no_root_scripts"
            empty_root.mkdir()
            with patch.object(tray, "ROOT", empty_root), \
                 patch.object(tray.os, "startfile", side_effect=lambda p, v: launched.append((Path(p), v)), create=True):
                dummy_tray.start_web_session()
                dummy_tray.web_launch.join(timeout=2)
            self.assertEqual(launched, [(written["13-loc-web.cmd"], "runas")])

    def test_cli_init_list_seed_and_reset_password_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["OGK_DATA"] = tmp
            env["PYTHONUTF8"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"

            def invoke(args, stdin_data=""):
                return subprocess.run(
                    [sys.executable, str(ROOT / "launcher.py"), "--role", *args, "--data", tmp],
                    cwd=str(ROOT),
                    env=env,
                    input=stdin_data,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=60,
                )

            r_init = invoke(["init-db"], stdin_data="ParentPass123!\n")
            self.assertEqual(r_init.returncode, 0, msg=r_init.stdout + r_init.stderr)
            self.assertTrue((Path(tmp) / "server.sqlite3").is_file())
            self.assertTrue((Path(tmp) / "policy.key").is_file())

            r_list = invoke(["list-children"])
            self.assertEqual(r_list.returncode, 0, msg=r_list.stdout + r_list.stderr)
            profiles = json.loads(r_list.stdout.strip().splitlines()[-1])
            self.assertEqual(len(profiles), 1)
            self.assertEqual(profiles[0]["events"], 0)
            cid = profiles[0]["id"]

            r_seed = invoke(["seed", "--child-id", str(cid), "--days", "7"])
            self.assertEqual(r_seed.returncode, 0, msg=r_seed.stdout + r_seed.stderr)
            self.assertIn("Đã nạp", r_seed.stdout)

            r_list2 = invoke(["list-children"])
            profiles2 = json.loads(r_list2.stdout.strip().splitlines()[-1])
            self.assertGreater(profiles2[0]["events"], 50)

            # Simulate locked account then reset via launcher CLI
            with contextlib.closing(sqlite3.connect(Path(tmp) / "server.sqlite3")) as conn:
                conn.execute("UPDATE parent SET failures=5, locked_until=9999999999 WHERE login='phuhuynh'")
                conn.commit()

            r_reset = invoke(["reset-password"], stdin_data="phuhuynh\nNewParentPass456!\n")
            self.assertEqual(r_reset.returncode, 0, msg=r_reset.stdout + r_reset.stderr)
            self.assertIn("Đã đặt lại mật khẩu", r_reset.stdout)

            with contextlib.closing(sqlite3.connect(Path(tmp) / "server.sqlite3")) as conn:
                failures, locked = conn.execute(
                    "SELECT failures, locked_until FROM parent WHERE login='phuhuynh'"
                ).fetchone()
                audit_ip = conn.execute(
                    "SELECT ip FROM audit WHERE action='password_reset' ORDER BY id DESC LIMIT 1"
                ).fetchone()
            self.assertEqual((failures, locked), (0, 0))
            self.assertIsNotNone(audit_ip)
            self.assertNotIn("127.0.0.1", audit_ip[0])

    def test_cli_dns_test_runs_70_domain_probe_against_local_dns(self):
        cat = Catalog()
        from dnslib import DNSRecord, QTYPE, RR, A
        import socketserver
        import threading

        class SyntheticUpstream(socketserver.BaseRequestHandler):
            def handle(self):
                raw, sock = self.request
                q = DNSRecord.parse(raw)
                rep = q.reply()
                if q.q.qtype == QTYPE.A:
                    rep.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
                sock.sendto(rep.pack(), self.client_address)

        up_srv = socketserver.UDPServer(("127.0.0.1", 0), SyntheticUpstream)
        up_port = up_srv.server_address[1]
        up_thread = threading.Thread(target=up_srv.serve_forever, daemon=True)
        up_thread.start()

        services = dns.start(lambda name: cat.decide(name, {}), "127.0.0.1", 0, upstream_port=up_port)
        proxy_port = services[0].server_address[1]
        try:
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "tray.token").write_text("tok-123", encoding="utf-8")
                buf = io.StringIO()
                with patch("lab.measure.metrics", return_value={"port": proxy_port, "upstream": "127.0.0.1"}), \
                     contextlib.redirect_stdout(buf):
                    rc = launcher.run_cli(["--role", "dns-test", "--data", tmp])
                self.assertEqual(rc, 0)
                out = buf.getvalue()
                self.assertIn("Chặn đúng: 50/50", out)
                self.assertIn("Giáo dục cho phép: 20/20", out)
                self.assertIn("Dương tính giả: 0", out)
                csv_path = Path(tmp) / "dns-70.csv"
                self.assertTrue(csv_path.is_file())
                lines = csv_path.read_text(encoding="utf-8-sig").strip().splitlines()
                self.assertEqual(len(lines), 71)
        finally:
            dns.stop(services)
            up_srv.shutdown()
            up_srv.server_close()

    def test_read_paired_identity_summary_and_spec_bundles_web_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(launcher.read_paired_identity_summary(tmp)["paired"])
            (Path(tmp) / "identity.bin").write_bytes(b"cipher")
            (Path(tmp) / "tls.pem").write_text("CERT", encoding="ascii")
            with patch("agent.runtime.unprotect", return_value={"device_id": "abcd1234efgh", "server_host": "192.168.1.9", "server_port": 8444}):
                summary = launcher.read_paired_identity_summary(tmp)
            self.assertTrue(summary["paired"])
            self.assertEqual(summary["device"], "abcd1234")
            self.assertEqual(summary["host"], "192.168.1.9")

        spec_src = (ROOT / "ogk-launcher.spec").read_text(encoding="utf-8")
        for expected in ("13-loc-web.cmd", "14-khoi-phuc-dns.cmd", "web-session.ps1", "server.seed", "lab.dns_evidence", "lab.measure"):
            self.assertIn(expected, spec_src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
