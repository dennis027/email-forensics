"""Domain helpers and suspicious-domain heuristics.

Heuristics are deliberately explainable: each returns a reason string an
investigator can verify by hand, with a score contribution.
"""
import ipaddress
import math
import re
import unicodedata
from collections import Counter
from functools import lru_cache

import tldextract

# Offline extractor: use the bundled Public Suffix List snapshot, never fetch at runtime.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Brands commonly impersonated in credential phishing -> their legitimate registered domains.
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com", "office365.com",
                  "sharepoint.com", "onmicrosoft.com"},
    "office365": {"office.com", "office365.com", "microsoft.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "google": {"google.com", "gmail.com", "googlemail.com", "youtube.com"},
    "gmail": {"gmail.com", "google.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazonses.com", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com", "facebookmail.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com", "dropboxmail.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "wellsfargo": {"wellsfargo.com"},
    "chase": {"chase.com", "jpmorgan.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "whatsapp": {"whatsapp.com"},
    "ledger": {"ledger.com"},
    "trezor": {"trezor.io"},
    "metamask": {"metamask.io", "consensys.io", "consensys.net"},
    "kraken": {"kraken.com"},
    "bradesco": {"bradesco.com.br", "bradescoseguros.com.br"},
    "mpesa": {"safaricom.co.ke"},
    "safaricom": {"safaricom.co.ke"},
}
LEGIT_BRAND_DOMAINS = set().union(*BRANDS.values())

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
    "rb.gy", "tiny.cc", "s.id", "t.ly", "lnkd.in", "bl.ink", "short.io", "v.gd", "qrco.de",
}

# Platforms that let anyone host content on a reputable-looking subdomain.
ABUSED_HOSTING = {
    "firebaseapp.com", "web.app", "netlify.app", "vercel.app", "herokuapp.com", "github.io", "pages.dev",
    "workers.dev", "glitch.me", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "azurewebsites.net",
    "blob.core.windows.net", "appspot.com", "000webhostapp.com", "weebly.com", "wixsite.com", "sites.google.com",
    "forms.gle", "docs.google.com", "storage.googleapis.com", "ipfs.io", "dweb.link", "r2.dev", "repl.co",
    "square.site", "godaddysites.com", "mailchimpsites.com", "webflow.io", "framer.app", "notion.site",
}

# TLDs with consistently high abuse rates (Spamhaus / Interisle reports). A weak signal on its own.
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "work", "country", "gq", "ml", "cf", "tk", "ga", "buzz", "rest",
    "fit", "cyou", "icu", "monster", "sbs", "cfd", "lol", "quest", "support", "live", "shop", "online", "site",
    "today", "loan", "bid", "win", "date", "review", "kim", "men", "party", "racing", "download", "stream",
}

FREE_MAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com", "icloud.com",
    "proton.me", "protonmail.com", "gmx.com", "gmx.net", "mail.com", "yandex.com", "yandex.ru", "zoho.com",
    "tutanota.com", "mail.ru",
}

# Visual confusables seen in typosquats, mapped to the character they imitate.
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
                            "@": "a", "$": "s", "|": "l", "!": "i"})
# Cyrillic / Greek letters that render identically to Latin ones (subset of Unicode confusables.txt).
SCRIPT_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "ν": "v", "ο": "o", "α": "a", "ι": "i", "κ": "k",
    "τ": "t", "ρ": "p", "ε": "e",
})
MULTI_GLYPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u"))


@lru_cache(maxsize=4096)
def split_domain(host):
    host = (host or "").strip().strip(".").lower()
    ext = _extract(host)
    registered = ".".join(p for p in (ext.domain, ext.suffix) if p) if ext.suffix else ext.domain
    return ext.subdomain, ext.domain, ext.suffix, registered


def registered_domain(host):
    return split_domain(host)[3]


def domain_of_address(address):
    if not address or "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().strip(">").lower()


def is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def is_public_ip(value):
    try:
        ip = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return ip.is_global


def domains_aligned(a, b, strict=False):
    """DMARC identifier alignment (RFC 7489 §3.1): relaxed = same organizational domain."""
    if not a or not b:
        return False
    a, b = a.lower().strip("."), b.lower().strip(".")
    if strict:
        return a == b
    return registered_domain(a) == registered_domain(b)


def levenshtein(a, b):
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def shannon_entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def normalize_confusables(label):
    """Map a label to its likely visual intent: NFKD-fold Unicode, then ASCII homoglyphs."""
    folded = unicodedata.normalize("NFKD", label.translate(SCRIPT_CONFUSABLES))
    folded = "".join(ch for ch in folded if not unicodedata.combining(ch))
    folded = folded.translate(HOMOGLYPHS)
    for src, dst in MULTI_GLYPHS:
        folded = folded.replace(src, dst)
    return folded


def decode_idn(host):
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return host


def lookalike_brand(host):
    """Return (brand, technique) if host imitates a known brand but is not one of its domains."""
    host = host.lower()
    registered = registered_domain(host)
    if not registered or registered in LEGIT_BRAND_DOMAINS:
        return None
    sub, label, _, _ = split_domain(host)
    unicode_label = decode_idn(label) if label.startswith("xn--") else label
    normalized = normalize_confusables(unicode_label)
    compact = normalized.replace("-", "")

    for brand in BRANDS:
        if label == brand:
            return brand, "brand name on an unrelated TLD"
        if normalized == brand or compact == brand:
            return brand, "homoglyph substitution"
        if len(brand) >= 5 and levenshtein(compact, brand) == 1:
            return brand, "typosquat (one character off)"
        tokens = normalized.split("-")
        if len(tokens) > 1 and brand in tokens or (len(brand) >= 5 and compact.startswith(brand)):
            return brand, "brand name combined with other words"
        if sub and brand in re.split(r"[.\-]", sub):
            return brand, "brand name in subdomain of unrelated domain"
    return None


def assess_domain(host):
    """Score a hostname. Returns list of {indicator, detail, score}."""
    host = (host or "").lower().strip(".")
    results = []
    if not host:
        return results

    def add(indicator, detail, score):
        results.append({"indicator": indicator, "detail": detail, "score": score})

    if is_ip(host):
        add("ip_host", f"URL points at a raw IP address ({host})", 25)
        return results

    sub, label, suffix, registered = split_domain(host)
    if "xn--" in host:
        add("punycode", f"Internationalized domain; renders as '{decode_idn(host)}' (possible homograph)", 25)
    elif any(ord(c) > 127 for c in host):
        add("non_ascii", "Non-ASCII characters in hostname (possible homograph)", 25)

    brand = lookalike_brand(host)
    if brand:
        add("brand_lookalike", f"Imitates '{brand[0]}' ({brand[1]})", 35)

    if registered in URL_SHORTENERS or host in URL_SHORTENERS:
        add("url_shortener", f"{registered} is a URL shortener that hides the final destination", 10)

    for hosting in ABUSED_HOSTING:
        if host == hosting or host.endswith("." + hosting):
            add("abused_hosting", f"Hosted on {hosting}, a free platform frequently abused for phishing pages", 15)
            break

    if suffix.split(".")[-1] in SUSPICIOUS_TLDS:
        add("suspicious_tld", f".{suffix} has a high abuse rate", 10)

    if sub and sub.count(".") >= 3:
        add("deep_subdomain", f"Unusually deep subdomain nesting ({sub})", 10)
    if len(host) > 60:
        add("long_hostname", f"Very long hostname ({len(host)} chars)", 5)
    if not label.startswith("xn--") and label.count("-") >= 3:
        add("many_hyphens", f"Many hyphens in '{label}' (keyword-stuffed domain)", 10)
    if len(label) >= 12 and shannon_entropy(label) > 3.8:
        add("high_entropy", f"Random-looking domain label '{label}' (possible DGA)", 10)
    return results
