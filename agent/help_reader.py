"""Read public help pages inside the rest screen, including same-site links."""
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


def allowed(url, domain):
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    return parts.scheme == "https" and (host == domain or host.endswith("." + domain)) and parts.username is None and parts.port in (None, 443)


class Reader(HTMLParser):
    def __init__(self, url, domain):
        super().__init__()
        self.url, self.domain = url, domain
        self.skip = 0
        self.parts, self.links = [], []
        self.link = None

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "noscript", "svg"}:
            self.skip += 1
        elif tag == "a" and not self.skip:
            target = urljoin(self.url, dict(attrs).get("href") or "")
            self.link = (target, []) if allowed(target, self.domain) else None
        elif tag in {"p", "div", "br", "li", "h1", "h2", "h3", "section"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in {"script", "style", "noscript", "svg"}:
            self.skip = max(0, self.skip - 1)
        elif tag == "a" and self.link:
            target, words = self.link
            label = " ".join(words).strip()
            if label and target != self.url and target not in dict(self.links) and len(self.links) < 120:
                self.links.append((target, label))
            self.link = None

    def handle_data(self, data):
        if self.skip:
            return
        words = " ".join(data.split())
        if words:
            self.parts.append(words + " ")
            if self.link:
                self.link[1].append(words)


def read_page(url, domain):
    if not allowed(url, domain):
        raise ValueError("Trang ngoài cổng trợ giúp.")
    class SiteRedirects(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not allowed(newurl, domain):
                raise ValueError("Chuyển hướng ra ngoài cổng trợ giúp.")
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    with build_opener(SiteRedirects()).open(Request(url, headers={"User-Agent":"Mozilla/5.0 OGK-Reader"}), timeout=8) as response:
        if response.headers.get_content_type() != "text/html":
            raise ValueError("Trang này không có bản văn bản.")
        reader = Reader(response.url, domain)
        reader.feed(response.read(1500000).decode(response.headers.get_content_charset() or "utf-8", errors="replace"))
    lines = [line.strip() for line in "".join(reader.parts).splitlines() if line.strip()]
    return "\n\n".join(lines), reader.links


# Official introduction: https://tongdai111.vn/sites/gioi-thieu
# Keep emergency guidance available even if the public site is unreachable.
HELP_111_HOME = "https://tongdai111.vn"
HELP_111_INTRO = HELP_111_HOME + "/sites/gioi-thieu"
HELP_111_OFFLINE = (
    "TRỢ GIÚP 111 — HƯỚNG DẪN NGOẠI TUYẾN\n\n"
    "Không tải được trang trực tuyến. Đây là hướng dẫn có sẵn trong OGK, "
    "không phải nội dung vừa tải từ website.\n\n"
    "Gọi 111 (miễn phí, 24/7) nếu em cần được bảo vệ, tư vấn hoặc "
    "hỗ trợ khi bị bạo lực, xâm hại, bỏ rơi hoặc có nguy cơ bị mua bán.\n\n"
    "Nếu có thể, hãy dùng điện thoại hoặc nhờ người lớn đáng tin cậy gọi giúp. "
    "OGK không tự thực hiện cuộc gọi.\n\n"
    "Nguồn tham khảo: Tổng đài Quốc gia Bảo vệ Trẻ em — "
    "https://tongdai111.vn/sites/gioi-thieu"
)


def read_help_page(url, domain):
    """Try the official introduction if the 111 homepage fails; never relax TLS."""
    if not allowed(url, domain):
        raise ValueError("Trang ngoài cổng trợ giúp.")
    if domain != "tongdai111.vn":
        return read_page(url, domain)
    # Alternate only on entry pages, so a failed article never silently opens another article.
    entry = url.rstrip("/")
    if entry == HELP_111_HOME:
        candidates = (url, HELP_111_INTRO)
    elif entry == HELP_111_INTRO:
        candidates = (url, HELP_111_HOME)
    else:
        candidates = (url,)
    for candidate in candidates:
        try:
            content, links = read_page(candidate, domain)
            if content.strip():
                return content, links
        except (OSError, ValueError):
            continue
    return HELP_111_OFFLINE, [
        (HELP_111_HOME, "Thử tải lại trang chủ 111"),
        (HELP_111_INTRO, "Thử tải trang giới thiệu chính thức"),
    ]
