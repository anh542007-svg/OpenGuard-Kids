import csv
import sys
from pathlib import Path

ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
SAFE = {"tongdai111.vn", "moet.gov.vn", "chinhphu.vn", "canhsatpccc.gov.vn"}
CATEGORIES = {"education", "entertainment", "social", "games", "age_restricted", "unknown"}
DENY = {"social", "games", "age_restricted"}
# The managed-network canary and public resolver hostnames are matched at label boundaries.
DNS_ENDPOINTS = {
    "use-application-dns.net",
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.nextdns.io",
    "dns.adguard-dns.com",
    "doh.cleanbrowsing.org",
    "dns.alidns.com",
    "dns.sb",
    "doh.dns.sb",
}
SAFESEARCH_IPV4 = {
    "google.com": "216.239.38.120",
    "www.google.com": "216.239.38.120",
    "google.com.vn": "216.239.38.120",
    "www.google.com.vn": "216.239.38.120",
    "bing.com": "204.79.197.220",
    "www.bing.com": "204.79.197.220",
}
SAFESEARCH_CNAME = {
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
}
SCHOOL_ZONES = {"edu.vn", "edu"}


def parents(name):
    labels = name.lower().rstrip(".").split(".")
    return [".".join(labels[index:]) for index in range(len(labels)-1)]


class Catalog:
    def __init__(self):
        with (ROOT/"agent/data/domains.csv").open(encoding="utf-8") as f:
            self.entries = {r["domain"]: r["category"] for r in csv.DictReader(f)}

    def is_protected(self, name):
        return any(suffix in SAFE or suffix in SCHOOL_ZONES or suffix.endswith(".edu") or self.entries.get(suffix)=="education" for suffix in parents(name))

    def explain(self, name, rules):
        name=name.lower().rstrip(".")
        suffixes=parents(name)
        for suffix in suffixes:
            if suffix in SAFE or suffix in SCHOOL_ZONES or suffix.endswith(".edu") or self.entries.get(suffix)=="education":
                return "allow", "Miền giáo dục hoặc trợ giúp luôn được mở."
        if any(suffix in DNS_ENDPOINTS for suffix in suffixes):
            return "block", "Gia đình dùng DNS có lọc trên máy này."
        if name in SAFESEARCH_IPV4:
            provider = "Bing" if name.endswith("bing.com") else "Google"
            return "safesearch", f"Tìm kiếm {provider} sử dụng SafeSearch."
        if name in SAFESEARCH_CNAME:
            return "safesearch", "Tìm kiếm DuckDuckGo sử dụng SafeSearch."
        for suffix in suffixes:
            if suffix in rules.get("permitted_domains", []):
                return "allow", "Phụ huynh đã cho phép miền "+suffix+"."
            if suffix in rules.get("blocked_domains", []):
                return "block", "Phụ huynh đã chặn miền "+suffix+" và tên miền con."
        category=next((self.entries[n] for n in suffixes if n in self.entries),"unknown")
        labels={"entertainment":"giải trí","games":"trò chơi","social":"mạng xã hội","age_restricted":"không phù hợp lứa tuổi"}
        if category in DENY or (category=="entertainment" and rules.get("web_mode")=="study"):
            return "block", "Quy tắc gia đình hạn chế nhóm "+labels[category]+"."
        if category=="unknown":
            if rules.get("web_mode") in {"review","study"} and "." in name and not name.endswith((".local",".arpa",".localhost")):
                return "block", "Miền chưa có trong danh mục. Em có thể đề nghị phụ huynh duyệt."
            return "allow", "Chính sách hiện tại cho phép miền chưa phân loại."
        return "allow", "Được mở theo danh mục của gia đình."

    def decide(self, name, rules):
        return self.explain(name,rules)[0]
