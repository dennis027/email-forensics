"""Received-chain tracing and general header anomaly detection."""
import re
from datetime import datetime, timedelta, timezone

from ..parsers.base import ParsedEmail, parse_date
from .common import FindingData
from .domains import FREE_MAIL, domain_of_address, domains_aligned, is_public_ip

IPV4 = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}"
IPV6 = r"(?:IPv6:)?[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}"
IP_RE = re.compile(rf"\[?({IPV4}|{IPV6})\]?")
CLAUSE_RE = re.compile(r"\b(from|by|via|with|id|for)\s+(.+?)(?=\s+\b(?:from|by|via|with|id|for)\b\s|;|$)", re.I)

SUSPICIOUS_MAILERS = re.compile(r"phpmailer|swiftmailer|sendblaster|atomic mail|gammadyne|massmail|leaf ?php|"
                                r"python-requests|smtplib|the bat|king ?phisher|gophish", re.I)

MAX_REASONABLE_HOP_DELAY = timedelta(hours=1)
CLOCK_SKEW = timedelta(minutes=5)


def _mask_comments(text):
    """Replace (possibly nested) parenthesised comments with '_' so keywords inside them are ignored."""
    out, depth = [], 0
    for ch in text:
        if ch == "(":
            depth += 1
        out.append("_" if depth or ch == ")" else ch)
        if ch == ")" and depth:
            depth -= 1
    return "".join(out)


def parse_received(value):
    """Split one Received header into its clauses (RFC 5321 §4.4) plus extracted IPs and timestamp."""
    text, _, date_part = value.rpartition(";")
    if not text:  # no ';' – no timestamp
        text, date_part = value, ""
    hop = {"raw": value, "from": "", "by": "", "with": "", "id": "", "for": "", "via": "",
           "from_ip": "", "timestamp": None}
    for match in CLAUSE_RE.finditer(_mask_comments(text)):
        key = match.group(1).lower()
        if not hop[key]:
            hop[key] = text[match.start(2):match.end(2)].strip()
    ips = [m.group(1).removeprefix("IPv6:") for m in IP_RE.finditer(hop["from"])]
    ips = [ip for ip in ips if ip.count(":") >= 2 or ip.count(".") == 3]
    # Prefer the bracketed/parenthesised IP the receiving MTA recorded (the TCP peer) over the HELO name.
    public = [ip for ip in ips if is_public_ip(ip)]
    hop["from_ip"] = (public or ips)[-1] if ips else ""
    hop["from_ips"] = ips
    dt = parse_date(date_part.strip())
    hop["timestamp"] = dt.isoformat() if dt else None
    return hop


def trace_received(parsed: ParsedEmail):
    """Return hops ordered origin -> destination, with per-hop delays."""
    hops = [parse_received(v) for v in reversed(parsed.get_all("Received"))]
    previous = None
    for index, hop in enumerate(hops, 1):
        hop["hop"] = index
        hop["delay_seconds"] = None
        current = datetime.fromisoformat(hop["timestamp"]) if hop["timestamp"] else None
        if current and previous:
            hop["delay_seconds"] = int((current - previous).total_seconds())
        if current:
            previous = current
    return hops


def originating_ip(parsed: ParsedEmail, hops):
    for header in ("X-Originating-IP", "X-Sender-IP", "X-Source-IP"):
        value = parsed.get(header)
        match = IP_RE.search(value or "")
        if match and is_public_ip(match.group(1)):
            return match.group(1), header
    for hop in hops:  # first public IP from the bottom of the chain
        for ip in hop["from_ips"]:
            if is_public_ip(ip):
                return ip, f"Received hop {hop['hop']}"
    return "", ""


def analyze_headers(parsed: ParsedEmail):
    findings = []
    hops = trace_received(parsed)
    origin_ip, origin_source = originating_ip(parsed, hops)
    now = datetime.now(timezone.utc)

    # --- Received chain -----------------------------------------------------
    if not hops:
        findings.append(FindingData("routing", "medium", "No Received headers",
                                    "A delivered message normally carries at least one Received header. Its absence "
                                    "suggests the file was crafted or headers were stripped.", score=15))
    for hop in hops:
        delay = hop["delay_seconds"]
        if delay is not None and delay < -CLOCK_SKEW.total_seconds():
            findings.append(FindingData(
                "routing", "medium", f"Received hop {hop['hop']} is timestamped before the previous hop",
                "Hops going backwards in time beyond normal clock skew can indicate forged Received headers "
                "inserted by the sender.", {"hop": hop["hop"], "delay_seconds": delay, "raw": hop["raw"]}, 15))
        elif delay is not None and delay > MAX_REASONABLE_HOP_DELAY.total_seconds():
            findings.append(FindingData(
                "routing", "low", f"Long delay ({delay // 60} min) at Received hop {hop['hop']}",
                "Large delays can come from queueing or greylisting, but also from messages held and replayed.",
                {"hop": hop["hop"], "delay_seconds": delay}, 3))
        if hop["timestamp"] and datetime.fromisoformat(hop["timestamp"]) > now + CLOCK_SKEW:
            findings.append(FindingData("routing", "medium", f"Received hop {hop['hop']} is dated in the future",
                                        evidence={"timestamp": hop["timestamp"]}, score=10))

    # --- Required / structural headers -----------------------------------------
    from_values = parsed.get_all("From")
    if not from_values:
        findings.append(FindingData("header", "high", "Missing From header", score=20))
    elif len(from_values) > 1:
        findings.append(FindingData("header", "high", "Multiple From headers",
                                    "RFC 5322 allows exactly one From header. Multiple values are used to show one "
                                    "sender to the user while a different one is authenticated.",
                                    {"from": from_values}, 30))
    if not parsed.message_id:
        findings.append(FindingData("header", "low", "Missing Message-ID", score=5))
    if not parsed.get("Date"):
        findings.append(FindingData("header", "low", "Missing Date header", score=5))
    elif parsed.date is None:
        findings.append(FindingData("header", "low", "Unparseable Date header", evidence={"date": parsed.get("Date")},
                                    score=5))
    elif parsed.date > now + timedelta(days=1):
        findings.append(FindingData("header", "medium", "Date header is in the future",
                                    evidence={"date": parsed.get("Date")}, score=10))

    # Date header vs. first hop: the client stamps Date, the first MTA stamps Received.
    if parsed.date and hops and hops[0]["timestamp"]:
        gap = (datetime.fromisoformat(hops[0]["timestamp"]) - parsed.date).total_seconds()
        if abs(gap) > 86400:
            findings.append(FindingData(
                "header", "medium", "Date header differs from first Received hop by more than a day",
                "Backdated or forward-dated messages are a common way to make phishing look like an old thread.",
                {"date": parsed.get("Date"), "first_hop": hops[0]["timestamp"], "gap_seconds": int(gap)}, 10))

    # --- Mailer fingerprint ----------------------------------------------------------
    mailer = parsed.get("X-Mailer") or parsed.get("User-Agent")
    if mailer and SUSPICIOUS_MAILERS.search(mailer):
        findings.append(FindingData("header", "medium", f"Bulk/scripted mailer: {mailer[:80]}",
                                    "This mailer is commonly used by phishing kits and mass-mailing scripts.",
                                    {"mailer": mailer}, 10))

    # --- Message-ID domain ---------------------------------------------------------
    _, from_addr = parsed.from_parsed
    from_domain = domain_of_address(from_addr)
    mid_domain = parsed.message_id.strip("<>").rpartition("@")[2].lower() if "@" in parsed.message_id else ""
    if from_domain and mid_domain and not domains_aligned(from_domain, mid_domain) and from_domain not in FREE_MAIL:
        findings.append(FindingData(
            "header", "info", "Message-ID domain differs from From domain",
            "Common with third-party senders (ESPs, CRMs), but worth noting alongside other indicators.",
            {"message_id_domain": mid_domain, "from_domain": from_domain}, 2))

    return {"hops": hops, "origin_ip": origin_ip, "origin_source": origin_source}, findings
