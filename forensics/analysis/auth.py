"""SPF / DKIM / DMARC validation.

Three layers, reported separately so an investigator can see where a verdict came from:

1. **Recorded results** – what the receiving MTA wrote into Authentication-Results / Received-SPF.
   Only the top-most Authentication-Results is trusted (RFC 8601 §5): lower ones may be forged by the sender.
2. **Alignment** – DMARC identifier alignment recomputed from headers (From vs. SPF MAIL FROM / DKIM d=).
3. **Live checks** (optional, needs DNS) – current DMARC/SPF records and a fresh DKIM signature verification.
   DKIM can legitimately fail live if the key was rotated or a gateway modified the body; this is noted.
"""
import logging
import re

from django.conf import settings

from ..parsers.base import ParsedEmail
from .common import FindingData
from .domains import domain_of_address, domains_aligned, registered_domain

log = logging.getLogger(__name__)

METHOD_RE = re.compile(r"\b(spf|dkim|dmarc|arc|bimi|iprev|auth|compauth)\s*=\s*([a-zA-Z]+)", re.I)
PROP_RE = re.compile(r"\b((?:smtp|header|policy|body)\.[a-z\-]+)\s*=\s*\"?([^\s;\"]+)\"?", re.I)
COMMENT_RE = re.compile(r"\([^)]*\)")


def parse_authentication_results(value):
    """Parse one Authentication-Results header into {authserv_id, results: [{method, result, props}]}."""
    head, _, rest = value.partition(";")
    results = []
    for clause in rest.split(";"):
        clause_nc = COMMENT_RE.sub("", clause)
        match = METHOD_RE.search(clause_nc)
        if not match:
            continue
        props = {k.lower(): v for k, v in PROP_RE.findall(clause_nc)}
        reason = re.search(r'reason="([^"]*)"', clause)
        results.append({"method": match.group(1).lower(), "result": match.group(2).lower(), "props": props,
                        "reason": reason.group(1) if reason else "", "raw": clause.strip()})
    return {"authserv_id": head.strip(), "results": results}


def parse_received_spf(value):
    result = value.strip().split(None, 1)[0].lower() if value.strip() else ""
    props = dict(re.findall(r"([a-z\-]+)=([^;\s]+)", value, re.I))
    return {"result": result, "client_ip": props.get("client-ip", ""),
            "envelope_from": props.get("envelope-from", "").strip('"<>'), "raw": value}


def parse_dkim_signature(value):
    tags = {}
    for part in value.split(";"):
        if "=" in part:
            key, _, val = part.partition("=")
            tags[key.strip().lower()] = "".join(val.split())
    return {"domain": tags.get("d", "").lower(), "selector": tags.get("s", ""), "algorithm": tags.get("a", ""),
            "headers": tags.get("h", ""), "body_length_limit": tags.get("l")}


def _first(results, method):
    return next((r for r in results if r["method"] == method), None)


# --- DNS ------------------------------------------------------------------------

def _txt_records(name):
    import dns.exception
    import dns.resolver

    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=5)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []  # authoritative "no such record"
    # SERVFAIL / timeouts propagate: "couldn't check" must never be reported as "no record".
    return [b"".join(r.strings).decode("utf-8", errors="replace") for r in answer]


def lookup_dmarc(domain):
    """Return the DMARC record for domain, falling back to the organizational domain (RFC 7489 §6.6.3)."""
    for candidate in dict.fromkeys([domain, registered_domain(domain)]):
        if not candidate:
            continue
        for record in _txt_records(f"_dmarc.{candidate}"):
            if record.lower().startswith("v=dmarc1"):
                tags = {k.strip().lower(): v.strip() for k, _, v in
                        (t.partition("=") for t in record.split(";") if "=" in t)}
                return {"domain": candidate, "record": record, "policy": tags.get("p", "none").lower(),
                        "subdomain_policy": tags.get("sp", "").lower(), "pct": tags.get("pct", "100")}
    return None


def lookup_spf(domain):
    for record in _txt_records(domain):
        if record.lower().startswith("v=spf1"):
            return record
    return None


def verify_dkim(raw_bytes):
    import dkim

    try:
        ok = dkim.verify(raw_bytes, timeout=5)
        return {"result": "pass" if ok else "fail"}
    except Exception as exc:  # DKIMException, DNS errors, malformed signatures
        return {"result": "error", "error": str(exc)[:300]}


# --- analysis ---------------------------------------------------------------------

def analyze_authentication(parsed: ParsedEmail, origin_ip=""):
    findings = []
    _, from_addr = parsed.from_parsed
    from_domain = domain_of_address(from_addr)

    ar_headers = parsed.get_all("Authentication-Results")
    parsed_ar = [parse_authentication_results(v) for v in ar_headers]
    trusted = parsed_ar[0] if parsed_ar else {"authserv_id": "", "results": []}
    results = trusted["results"]

    spf, dkim_results, dmarc = _first(results, "spf"), [r for r in results if r["method"] == "dkim"], _first(results, "dmarc")
    received_spf = [parse_received_spf(v) for v in parsed.get_all("Received-SPF")]
    if not spf and received_spf:
        spf = {"method": "spf", "result": received_spf[0]["result"],
               "props": {"smtp.mailfrom": received_spf[0]["envelope_from"]}, "reason": "", "raw": received_spf[0]["raw"]}

    signatures = [parse_dkim_signature(v) for v in parsed.get_all("DKIM-Signature")]

    # Identifiers used for alignment
    mailfrom = (spf or {}).get("props", {}).get("smtp.mailfrom", "") or parsed.return_path
    mailfrom_domain = domain_of_address(mailfrom) if "@" in mailfrom else mailfrom.lower()
    dkim_pass_domains = [r["props"].get("header.d") or r["props"].get("header.i", "").lstrip("@").split("@")[-1]
                         for r in dkim_results if r["result"] == "pass"]
    dkim_pass_domains = [d.lower() for d in dkim_pass_domains if d]

    spf_aligned = bool(spf and spf["result"] == "pass" and domains_aligned(from_domain, mailfrom_domain))
    dkim_aligned = any(domains_aligned(from_domain, d) for d in dkim_pass_domains)

    summary = {
        "authserv_id": trusted["authserv_id"],
        "spf": {"result": spf["result"] if spf else "none", "mailfrom_domain": mailfrom_domain,
                "aligned": spf_aligned},
        "dkim": {"results": [{"result": r["result"], "domain": r["props"].get("header.d", ""),
                              "selector": r["props"].get("header.s", "")} for r in dkim_results] or
                 [{"result": "none"}],
                 "signatures": signatures, "aligned": dkim_aligned},
        "dmarc": {"result": dmarc["result"] if dmarc else "none",
                  "policy": (dmarc or {}).get("props", {}).get("policy.published-domain-policy", "")},
        "from_domain": from_domain,
        "dmarc_alignment_pass": spf_aligned or dkim_aligned,
        "all_authentication_results": parsed_ar,
        "received_spf": received_spf,
        "untrusted_authentication_results": len(parsed_ar) - 1 if parsed_ar else 0,
        "live": {},
    }

    # --- findings from recorded results ---
    if not parsed_ar and not received_spf:
        findings.append(FindingData(
            "auth", "info", "No Authentication-Results recorded",
            "The receiving server did not record SPF/DKIM/DMARC results (or they were stripped on export). "
            "Authentication could not be confirmed from headers; see live checks.", score=3))
    if spf:
        sev, score = {"fail": ("high", 20), "softfail": ("medium", 10), "permerror": ("low", 5),
                      "temperror": ("info", 0), "none": ("low", 5), "neutral": ("low", 5)}.get(spf["result"], (None, 0))
        if sev:
            findings.append(FindingData("auth", sev, f"SPF {spf['result']}",
                                        f"The sending IP is not authorised to send for '{mailfrom_domain}'."
                                        if spf["result"] in ("fail", "softfail") else "",
                                        {"spf": spf["raw"]}, score))
    for r in dkim_results:
        if r["result"] in ("fail", "permerror", "neutral", "policy"):
            findings.append(FindingData("auth", "high" if r["result"] == "fail" else "medium",
                                        f"DKIM {r['result']} for d={r['props'].get('header.d', '?')}",
                                        "The signature did not verify: the message was altered or the signature "
                                        "is forged.", {"dkim": r["raw"]}, 15 if r["result"] == "fail" else 8))
    if dmarc and dmarc["result"] in ("fail", "permerror"):
        findings.append(FindingData("auth", "high", f"DMARC {dmarc['result']} for {from_domain}",
                                    "Neither SPF nor DKIM produced an aligned pass for the visible From domain. "
                                    "This is the strongest single header indicator of domain spoofing.",
                                    {"dmarc": dmarc["raw"]}, 30))
    if any(s.get("body_length_limit") for s in signatures):
        findings.append(FindingData("auth", "medium", "DKIM signature uses l= body length limit",
                                    "Content can be appended after the signed portion without breaking DKIM.",
                                    {"signatures": signatures}, 10))
    if summary["untrusted_authentication_results"]:
        findings.append(FindingData(
            "auth", "info", "Multiple Authentication-Results headers",
            "Only the top-most header (added by the final receiving server) is trusted. Lower ones may have been "
            "inserted by an intermediary or forged by the sender.",
            {"authserv_ids": [a["authserv_id"] for a in parsed_ar]}, 0))

    # --- live checks ---
    if settings.ENABLE_DNS_LOOKUPS and from_domain:
        live = summary["live"]
        checks = [("dmarc_record", lookup_dmarc, from_domain),
                  ("spf_record", lookup_spf, mailfrom_domain or from_domain)]
        if parsed.raw_bytes and signatures:
            checks.append(("dkim_verify", verify_dkim, parsed.raw_bytes))
        for key, fn, arg in checks:
            try:
                live[key] = fn(arg)
            except Exception as exc:  # DNS outages must not fail the analysis or fabricate findings
                log.warning("Live check %s failed for %s: %s", key, from_domain, exc)
                live.setdefault("errors", {})[key] = f"{type(exc).__name__}: {exc}"[:300]
        if "dmarc_record" in live and live["dmarc_record"] is None:
            findings.append(FindingData("auth", "medium", f"{from_domain} publishes no DMARC record",
                                        "Without DMARC, receivers have no policy for rejecting mail that spoofs "
                                        "this domain.", {"domain": from_domain}, 8))
        elif live.get("dmarc_record") and live["dmarc_record"]["policy"] == "none" and not summary["dmarc_alignment_pass"]:
            findings.append(FindingData("auth", "low", f"{from_domain} DMARC policy is p=none (monitor only)",
                                        "Spoofed mail is not rejected or quarantined by policy.",
                                        live["dmarc_record"], 3))
        if live.get("dkim_verify", {}).get("result") == "fail" and dkim_pass_domains:
            findings.append(FindingData("auth", "info", "DKIM no longer verifies (live)",
                                        "The receiving server recorded a pass, but re-verification now fails. Usually "
                                        "key rotation or modification after delivery (e.g. a security gateway).",
                                        live["dkim_verify"], 0))
        elif live.get("dkim_verify", {}).get("result") == "fail" and not results:
            findings.append(FindingData("auth", "medium", "DKIM signature fails live verification",
                                        evidence=live["dkim_verify"], score=10))

    return summary, findings
