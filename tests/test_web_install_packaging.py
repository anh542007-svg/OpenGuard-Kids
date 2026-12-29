"""Source-level regression guards; Windows installation is tested separately."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class WebInstallPackagingTests(unittest.TestCase):
    def test_install_includes_web_launchers_before_users_acl(self):
        self.check_copy("install-service.ps1", "$dest")

    def test_update_includes_web_launchers_before_users_acl(self):
        self.check_copy("update-service.ps1", "$stage")

    def check_copy(self, filename, destination):
        script = (ROOT / filename).read_text(encoding="utf-8-sig")
        for relative in ("13-loc-web.cmd", "14-khoi-phuc-dns.cmd", "lab/web-session.ps1"):
            self.assertTrue((ROOT / relative).is_file())
            self.assertIn(relative.replace("/", chr(92)), script)
        copy = "Copy-Item -LiteralPath $webFile -Destination (Join-Path " + destination + " $relative) -Force -ErrorAction Stop"
        self.assertIn("$webFile = Join-Path $PSScriptRoot $relative", script)
        self.assertIn(copy, script)
        self.assertLess(script.index(copy), script.index("icacls " + destination + " /grant"))


if __name__ == "__main__":
    unittest.main()
