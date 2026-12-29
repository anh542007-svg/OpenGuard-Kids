"""Pure standard-library tests for detecting a real Windows DNS route."""
import socket
import unittest
from unittest.mock import patch
from agent.web_route import CANARY, CANARY_IP, windows_route_ok
from agent.catalog import Catalog


class WindowsDnsPath(unittest.TestCase):
    @patch("agent.web_route.socket.getaddrinfo")
    def test_canary_answer_means_windows_route_active(self, resolve):
        resolve.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (CANARY_IP, 0))]
        self.assertTrue(windows_route_ok())
        self.assertEqual(resolve.call_args.args[0], CANARY)

    @patch("agent.web_route.socket.getaddrinfo")
    def test_incorrect_address_not_considered_active(self, resolve):
        resolve.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.1", 0))]
        self.assertFalse(windows_route_ok())

    @patch("agent.web_route.socket.getaddrinfo", side_effect=socket.gaierror(-2, "not found"))
    def test_failed_resolution_not_considered_active(self, resolve):
        self.assertFalse(windows_route_ok())


class WebModeMatrix(unittest.TestCase):
    def test_three_modes_have_distinct_web_decisions(self):
        catalog = Catalog()
        domains = ("www.khanacademy.org", "www.chess.com",
                   "example.com", "www.youtube.com")
        expected = {
            "standard": ("allow", "block", "allow", "allow"),
            "review": ("allow", "block", "block", "allow"),
            "study": ("allow", "block", "block", "block"),
        }
        for mode, answers in expected.items():
            self.assertEqual(answers, tuple(catalog.decide(domain, {"web_mode": mode})
                                            for domain in domains))

    def test_immutable_school_allow_and_manual_subdomain_block(self):
        catalog = Catalog()
        self.assertEqual(catalog.decide("sub.chess.com", {"permitted_domains": ["chess.com"]}), "allow")
        self.assertEqual(catalog.decide("www.example.com", {"blocked_domains": ["example.com"]}), "block")
        self.assertEqual(catalog.decide("www.tongdai111.vn", {"blocked_domains": ["tongdai111.vn"]}), "allow")


if __name__ == "__main__":
    unittest.main()
