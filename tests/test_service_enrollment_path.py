"""Source-level regression checks for frozen local enrollment; no Windows execution."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class EnrollmentPathTests(unittest.TestCase):
    def check_script(self, name, invocation):
        text = (ROOT / name).read_text(encoding="utf-8-sig")
        block = "if ([string]::IsNullOrWhiteSpace($env:OGK_DATA)) {\n    $env:OGK_DATA = Join-Path $PSScriptRoot '.lab'\n}"
        self.assertIn(block, text)
        self.assertLess(text.index(block), text.index(invocation))

    def test_install_anchors_local_cert_directory(self):
        self.check_script("install-service.ps1", "& $cliExe setup-service")

    def test_update_anchors_local_cert_directory(self):
        self.check_script("update-service.ps1", "& $sourceCli setup-service")
