"""Orchestrates local (offline) analysis and VirusTotal enrichment of an EmailSample."""
import logging

from django.conf import settings
from django.core.files.base import ContentFile
from django.db import transaction
from django.utils import timezone

from ..models import Attachment, EmailSample, ExtractedURL, Finding
from ..parsers import parse_email
from . import attachments as att_mod
from . import yara_scan
from .auth import analyze_authentication
from .common import FindingData
from .headers import analyze_headers
from .scoring import rescore
from .spoofing import analyze_spoofing
from .urls import collect_urls
from .virustotal import VirusTotalClient, VirusTotalError, verdict_from

log = logging.getLogger(__name__)

URL_SCAN_TYPES = {"html", "svg", "pdf", "rtf", "unknown"}
MAX_URL_FINDINGS = 15
MAX_STORED_BODY = 2_000_000


def _save_findings(sample, findings):
    Finding.objects.bulk_create([
        Finding(email=sample, category=f.category, severity=f.severity, title=f.title[:255],
                description=f.description, evidence=f.evidence, score=f.score)
        for f in findings
    ])


def _yara_findings(matches, subject):
    out = []
    for m in matches:
        out.append(FindingData("yara", yara_scan.match_severity(m), f"YARA {m['rule']} matched {subject}",
                               m.get("meta", {}).get("description", ""),
                               {"target": subject, "rule": m["rule"], "tags": m["tags"], "strings": m["strings"][:5]},
                               yara_scan.match_score(m)))
    return out


DOMAIN_INDICATORS = {"brand_lookalike", "punycode", "non_ascii", "suspicious_tld", "deep_subdomain", "long_hostname",
                     "many_hyphens", "high_entropy", "abused_hosting", "url_shortener", "ip_host"}


def _url_findings(url_rows):
    """One finding per destination host, merging indicators from every URL that points there."""
    groups = {}
    for row in url_rows:
        scored = [i for i in row["indicators"] if i["score"]]
        if not scored:
            continue
        key = row["domain"] or row["url"][:80]
        group = groups.setdefault(key, {"urls": [], "indicators": {}})
        group["urls"].append(row["unwrapped_url"] or row["url"])
        for ind in scored:
            group["indicators"].setdefault(ind["indicator"], ind)
    out = []
    for key, group in groups.items():
        indicators = list(group["indicators"].values())
        score = min(40, sum(i["score"] for i in indicators))
        domain_only = all(i["indicator"] in DOMAIN_INDICATORS for i in indicators)
        severity = "high" if score >= 30 else "medium" if score >= 15 else "low"
        out.append(FindingData(
            "domain" if domain_only else "url", severity,
            f"Suspicious {'domain' if domain_only else 'link'}: {key}",
            "; ".join(i["detail"] for i in indicators),
            {"urls": sorted(set(group["urls"]))[:20], "indicators": [i["indicator"] for i in indicators]}, score))
    return sorted(out, key=lambda f: -f.score)[:MAX_URL_FINDINGS]


def analyze_locally(sample: EmailSample):
    """Parse and run all offline analyzers. Replaces any previous results (idempotent re-analysis)."""
    with sample.file.open("rb") as fh:
        data = fh.read()
    parsed = parse_email(data, sample.file_type)
    findings = []

    header_result, header_findings = analyze_headers(parsed)
    findings += header_findings
    auth_summary, auth_findings = analyze_authentication(parsed, header_result["origin_ip"])
    findings += auth_findings
    findings += analyze_spoofing(parsed, auth_summary)

    with transaction.atomic():
        sample.attachments.all().delete()
        sample.urls.all().delete()
        sample.findings.all().delete()

        display, from_addr = parsed.from_parsed
        sample.subject = parsed.subject[:10000]
        sample.from_address, sample.from_display_name = from_addr[:512], display[:512]
        sample.to_addresses, sample.cc_addresses = parsed.addresses("To"), parsed.addresses("Cc")
        sample.reply_to, sample.return_path = parsed.reply_to[:512], parsed.return_path[:512]
        sample.message_id, sample.sent_date = parsed.message_id[:998], parsed.date
        sample.body_text = parsed.body_text[:MAX_STORED_BODY]
        sample.body_html = parsed.body_html[:MAX_STORED_BODY]
        sample.headers = [[k, v] for k, v in parsed.headers]
        sample.received_hops = header_result["hops"]
        sample.origin_ip = header_result["origin_ip"]
        sample.authentication = auth_summary

        # Attachments: hash, triage, persist evidence copy, YARA
        url_sources = []
        for pa in parsed.attachments:
            h = att_mod.hashes(pa.data)
            detected, att_findings = att_mod.triage(pa.filename, pa.content_type, pa.data)
            matches = yara_scan.scan_bytes(pa.data)
            att_findings += _yara_findings(matches, pa.filename or h["sha256"][:12])
            attachment = Attachment(email=sample, filename=pa.filename[:512], content_type=pa.content_type[:255],
                                    detected_type=detected, size=len(pa.data), yara_matches=matches,
                                    is_suspicious=any(f.score >= 20 for f in att_findings), **h)
            if pa.data:
                attachment.file.save(h["sha256"], ContentFile(pa.data), save=False)
            attachment.save()
            findings += att_findings
            if detected in URL_SCAN_TYPES:
                url_sources.append((pa.filename, pa.data))

        # YARA over the HTML body too (inline credential forms, smuggling)
        if parsed.body_html:
            findings += _yara_findings(yara_scan.scan_bytes(parsed.body_html.encode("utf-8", "replace")),
                                       "HTML body")

        # URLs
        url_rows = collect_urls(parsed, url_sources)
        ExtractedURL.objects.bulk_create([ExtractedURL(email=sample, **row) for row in url_rows])
        findings += _url_findings(url_rows)

        _save_findings(sample, findings)
        rescore(sample)
        sample.save()
    return sample


def enrich_with_virustotal(sample: EmailSample, client=None):
    client = client or VirusTotalClient()
    if not client.enabled:
        sample.virustotal_summary = {"enabled": False}
        sample.save(update_fields=["virustotal_summary"])
        return sample

    budget = settings.VIRUSTOTAL_MAX_LOOKUPS
    summary = {"enabled": True, "lookups": 0, "errors": [], "malicious_hits": 0}
    findings = []

    def lookup(fn, arg):
        nonlocal budget
        if budget <= 0:
            return None
        budget -= 1
        summary["lookups"] += 1
        try:
            return fn(arg)
        except (VirusTotalError, OSError) as exc:  # requests errors subclass OSError
            summary["errors"].append(str(exc)[:200])
            return None

    # Attachments first (highest value), deduplicated by hash.
    seen_hashes = {}
    for att in sample.attachments.all():
        if att.sha256 not in seen_hashes:
            seen_hashes[att.sha256] = lookup(client.file_report, att.sha256)
        result = seen_hashes[att.sha256]
        if result is None:
            continue
        att.virustotal = result
        verdict = verdict_from(result)
        if verdict:
            att.is_suspicious = True
            summary["malicious_hits"] += 1
            label = result.get("popular_threat_label") or ""
            findings.append(FindingData(
                "virustotal", verdict[0],
                f"VirusTotal: {att.filename or att.sha256[:12]} flagged by {result['malicious']} engines",
                f"Threat label: {label}" if label else "",
                {"sha256": att.sha256, "permalink": result["permalink"], "flagged_by": result["flagged_by"]},
                verdict[1]))
        att.save(update_fields=["virustotal", "is_suspicious"])

    # Then URLs: suspicious ones first, one lookup per unique target.
    urls = sorted(sample.urls.all(), key=lambda u: (not u.is_suspicious, u.id))
    seen_urls = {}
    for u in urls:
        target = u.unwrapped_url or u.url
        if not target.lower().startswith(("http://", "https://")):
            continue
        if target not in seen_urls:
            if budget <= 0:
                break
            seen_urls[target] = lookup(client.url_report, target)
        result = seen_urls[target]
        if result is None:
            continue
        u.virustotal = result
        verdict = verdict_from(result)
        if verdict:
            u.is_suspicious = True
            summary["malicious_hits"] += 1
            findings.append(FindingData("virustotal", verdict[0],
                                        f"VirusTotal: URL on {u.domain} flagged by {result['malicious']} engines",
                                        "", {"url": target, "permalink": result["permalink"],
                                             "flagged_by": result["flagged_by"]}, verdict[1]))
        u.save(update_fields=["virustotal", "is_suspicious"])

    with transaction.atomic():
        sample.findings.filter(category=Finding.Category.VIRUSTOTAL).delete()
        _save_findings(sample, findings)
        sample.virustotal_summary = summary
        rescore(sample)
        sample.save(update_fields=["virustotal_summary", "risk_score", "verdict"])
    return sample


def mark_completed(sample):
    sample.status = EmailSample.Status.COMPLETED
    sample.analyzed_at = timezone.now()
    sample.error = ""
    sample.save(update_fields=["status", "analyzed_at", "error"])
