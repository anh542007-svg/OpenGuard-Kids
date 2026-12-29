import unittest
from unittest.mock import patch, call
from urllib.error import URLError
from agent import help_reader as h


class HelpRecovery(unittest.TestCase):
    @patch.object(h, "read_page")
    def test_home_success_unchanged(self, read):
        read.return_value = ("111 online", [])
        self.assertEqual(h.read_help_page(h.HELP_111_HOME, "tongdai111.vn"), read.return_value)
        read.assert_called_once_with(h.HELP_111_HOME, "tongdai111.vn")

    @patch.object(h, "read_page")
    def test_timeout_then_official_intro(self, read):
        read.side_effect = [TimeoutError(), ("111 introduction", [])]
        self.assertEqual(h.read_help_page(h.HELP_111_HOME, "tongdai111.vn"), ("111 introduction", []))
        self.assertEqual(read.call_args_list, [call(h.HELP_111_HOME, "tongdai111.vn"), call(h.HELP_111_INTRO, "tongdai111.vn")])

    @patch.object(h, "read_page")
    def test_offline_explicit_with_retry_links(self, read):
        read.side_effect = URLError("offline")
        content, links = h.read_help_page(h.HELP_111_HOME, "tongdai111.vn")
        self.assertIn("NGOẠI TUYẾN", content)
        self.assertIn("miễn phí, 24/7", content)
        self.assertTrue(all(h.allowed(url, "tongdai111.vn") for url, _ in links))
        self.assertEqual(read.call_count, 2)

    @patch.object(h, "read_page")
    def test_disallowed_url_not_fetched(self, read):
        with self.assertRaises(ValueError):
            h.read_help_page("https://other.test", "tongdai111.vn")
        read.assert_not_called()

    @patch.object(h, "read_page")
    def test_education_unchanged(self, read):
        read.return_value = ("education", [])
        self.assertEqual(h.read_help_page("https://moet.gov.vn", "moet.gov.vn"), read.return_value)
        read.assert_called_once_with("https://moet.gov.vn", "moet.gov.vn")

    @patch.object(h, "read_page")
    def test_empty_page_fallback(self, read):
        read.side_effect = [(" ", []), ("intro", [])]
        self.assertEqual(h.read_help_page(h.HELP_111_HOME, "tongdai111.vn"), ("intro", []))

    @patch.object(h, "read_page")
    def test_article_failure_does_not_substitute_online_content(self, read):
        read.side_effect = TimeoutError()
        content, _ = h.read_help_page(h.HELP_111_HOME + "/tin/example", "tongdai111.vn")
        self.assertIn("NGOẠI TUYẾN", content)
        self.assertEqual(read.call_count, 1)
