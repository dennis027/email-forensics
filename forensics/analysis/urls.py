"""URL extraction and per-URL risk indicators."""
import html
import re
from html.parser import HTMLParser
from urllib.parse import parse_qs, unquote, urlsplit

from .domains import assess_domain, domains_aligned, registered_domain

URL_RE = re.compile(r"""(?i)\b((?:https?|ftp)://[^\s<>"'`{}|\\^\[\]]+|www\.[a-z0-9\-]+\.[^\s<>"'`{}|\\^\[\]]+)""")
PDF_URI_RE = re.compile(rb"/URI\s*\(([^)]{4,2048})\)")
TRAILING_PUNCT = ".,;:!?)]}'\""

# Link wrappers that hide the real destination in a query parameter.
WRAPPERS = {
    "safelinks.protection.outlook.com": "url",
    "urldefense.proofpoint.com": "u",
    "www.google.com": "q",
    "google.com": "q",
    "l.facebook.com": "u",
    "lm.facebook.com": "u",
    "out.reddit.com": "url",
    "click.redditmail.com": "url",
}
RISKY_EXTENSIONS = (".exe", ".scr", ".js", ".vbs", ".hta", ".bat", ".cmd", ".ps1", ".msi", ".iso", ".img", ".lnk",
                    ".zip", ".rar", ".7z", ".html", ".htm", ".shtml", ".svg", ".apk", ".jar", ".one", ".docm", ".xlsm")
CREDENTIAL_PATH = re.compile(r"login|signin|sign-in|verify|account|password|secure|update|auth|wp-admin|webscr|"
                             r"banking|validate|unlock|recover", re.I)


class _LinkCollector(HTMLParser):
    TAG_ATTRS = {"a": "href", "area": "href", "form": "action", "iframe": "src", "frame": "src", "script": "src",
                 "meta": "content", "img": "src", "link": "href", "embed": "src", "object": "data"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []  # (url, anchor_text, tag)
        self._open_anchor = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        attr = self.TAG_ATTRS.get(tag)
        if not attr or not attrs.get(attr):
            return
        value = attrs[attr].strip()
        if tag == "meta":  # <meta http-equiv="refresh" content="0;url=...">
            if (attrs.get("http-equiv") or "").lower() != "refresh":
                return
            match = re.search(r"url\s*=\s*['\"]?([^'\";]+)", value, re.I)
            if not match:
                return
            value = match.group(1)
        if tag == "a":
            self._open_anchor = [value, []]
        else:
            self.links.append((value, "", tag))

    def handle_data(self, data):
        if self._open_anchor is not None:
            self._open_anchor[1].append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._open_anchor is not None:
            url, text = self._open_anchor
            self.links.append((url, " ".join("".join(text).split()), "a"))
            self._open_anchor = None


def _clean(url):
    url = html.unescape(url).strip()
    while url and url[-1] in TRAILING_PUNCT:
        # keep balanced parentheses that belong to the URL (Wikipedia-style)
        if url[-1] == ")" and url.count("(") >= url.count(")"):
            break
        url = url[:-1]
    if url.lower().startswith("www."):
        url = "http://" + url
    return url


def unwrap(url, depth=0):
    """Follow known link-wrapper parameters (SafeLinks, Proofpoint v2, Google/Facebook redirects)."""
    if depth > 3:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    host = (parts.hostname or "").lower()
    for wrapper, param in WRAPPERS.items():
        if host == wrapper or host.endswith("." + wrapper):
            values = parse_qs(parts.query).get(param)
            if not values:
                return url
            target = values[0]
            if "urldefense.proofpoint.com" in host:  # v2 encoding: '-' => '%', '_' => '/'
                target = unquote(target.replace("-", "%").replace("_", "/"))
            if target.startswith(("http://", "https://")):
                return unwrap(target, depth + 1)
    return url


def extract_from_text(text):
    return [_clean(m.group(1)) for m in URL_RE.finditer(text or "")]


def extract_from_html(markup):
    collector = _LinkCollector()
    try:
        collector.feed(markup or "")
        collector.close()
    except Exception:
        pass
    links = [(_clean(u), t, tag) for u, t, tag in collector.links]
    # Also catch URLs that only appear in text/scripts (e.g. JS redirects).
    seen = {u for u, _, _ in links}
    links += [(u, "", "text") for u in extract_from_text(markup) if u not in seen]
    return links


def extract_from_bytes(data: bytes):
    """URLs in attachments: PDF /URI actions plus any URL-like strings."""
    urls = [_clean(m.group(1).decode("latin-1")) for m in PDF_URI_RE.finditer(data)]
    urls += extract_from_text(data[:5_000_000].decode("utf-8", errors="ignore"))
    return urls


def assess_url(url, anchor_text="", tag="a"):
    indicators = []

    def add(indicator, detail, score):
        indicators.append({"indicator": indicator, "detail": detail, "score": score})

    scheme = url.split(":", 1)[0].lower()
    if scheme in ("javascript", "vbscript"):
        add("script_uri", f"{scheme}: URI executes code when clicked", 30)
        return indicators, ""
    if scheme == "data":
        add("data_uri", "data: URI embeds content directly (used for HTML smuggling / inline phishing pages)", 25)
        return indicators, ""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        add("malformed", "URL could not be parsed", 5)
        return indicators, ""

    indicators.extend(assess_domain(host))
    if parts.username:
        add("userinfo", f"'@' trick: the browser goes to '{host}', not '{parts.username}'", 30)
    if port and port not in (80, 443):
        add("nonstandard_port", f"Non-standard port {port}", 10)
    path = unquote(parts.path).lower()
    if path.endswith(RISKY_EXTENSIONS):
        add("risky_download", f"Links directly to a {path.rsplit('.', 1)[-1]} file", 15)
    if scheme == "http" and CREDENTIAL_PATH.search(parts.path + "?" + parts.query):
        add("cleartext_credential_path", "Credential-themed path served over plain HTTP", 10)
    if url.count("%") > 10 or "//" in parts.path.lstrip("/"):
        add("obfuscated", "Heavy percent-encoding or embedded URL in path", 5)
    if tag == "form":
        add("form_action", "HTML form submits data to this URL (possible credential harvesting)", 25)

    # Anchor text shows one domain, href goes to another.
    shown = extract_from_text(anchor_text)
    if not shown and re.fullmatch(r"[a-z0-9\-]+(\.[a-z0-9\-]+)+(/\S*)?", anchor_text.strip().lower()):
        shown = ["http://" + anchor_text.strip()]
    if shown and host:
        shown_host = (urlsplit(shown[0]).hostname or "").lower()
        if shown_host and not domains_aligned(shown_host, host):
            add("anchor_mismatch", f"Link text shows '{shown_host}' but points to '{host}'", 30)
    return indicators, host


def collect_urls(parsed, attachment_payloads=()):
    """Return de-duplicated list of dicts ready for ExtractedURL."""
    raw = []
    for url in extract_from_text(parsed.body_text):
        raw.append((url, "", "text", "text"))
    for url, anchor, tag in extract_from_html(parsed.body_html):
        raw.append((url, anchor, tag, "html"))
    for name, data in attachment_payloads:
        head = data[:2048].lstrip().lower()
        if name.lower().endswith((".html", ".htm", ".shtml", ".svg")) or head.startswith((b"<!doctype html", b"<html")):
            for url, anchor, tag in extract_from_html(data.decode("utf-8", errors="replace")):
                raw.append((url, anchor, tag, "attachment"))
        else:
            for url in extract_from_bytes(data):
                raw.append((url, "", "attachment", "attachment"))
    for header in ("List-Unsubscribe",):
        for url in extract_from_text(parsed.get(header)):
            raw.append((url, "", "header", "header"))

    results, seen = [], set()
    for url, anchor, tag, source in raw:
        if not url or url.lower().startswith(("mailto:", "tel:", "cid:", "#")):
            continue
        key = (url, anchor)
        if key in seen:
            continue
        seen.add(key)
        target = unwrap(url)
        indicators, host = assess_url(target, anchor, tag)
        if target != url:
            indicators.append({"indicator": "wrapped", "detail": "Destination unwrapped from a link-protection "
                                                                 "or redirect service", "score": 0})
        if tag in ("img",) and not indicators:
            continue  # ordinary remote images are noise
        results.append({
            "url": url[:4000], "unwrapped_url": target[:4000] if target != url else "", "domain": host,
            "registered_domain": registered_domain(host) if host else "", "source": source,
            "anchor_text": anchor[:1000], "indicators": indicators,
            "is_suspicious": sum(i["score"] for i in indicators) >= 20,
        })
    return results
