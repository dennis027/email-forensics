"""Phishing investigation report: structured dict -> JSON / Markdown / HTML."""
import json
from collections import defaultdict

from django.template.loader import render_to_string
from django.utils import timezone

from .models import Finding, Severity, Verdict

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

RECOMMENDATIONS = {
    Verdict.MALICIOUS: [
        "Quarantine/purge this message from all mailboxes (search by Message-ID, sender and attachment hashes).",
        "Block the sender address/domain, the origin IP and all listed malicious URLs/domains at the mail gateway "
        "and web proxy.",
        "Add attachment hashes to EDR blocklists and hunt for them across endpoints.",
        "Identify recipients who opened attachments or clicked links; isolate affected hosts and reset credentials.",
        "Report to the impersonated brand's abuse team and submit IOCs to your threat-intel platform.",
    ],
    Verdict.PHISHING: [
        "Purge the message from all recipient mailboxes.",
        "Block the sender domain and listed suspicious URLs/domains.",
        "Check proxy/DNS logs for clicks on the listed URLs; force password reset and session revocation for any "
        "user who submitted credentials, and review their MFA methods and mailbox rules.",
        "Notify recipients with a short awareness message referencing this lure.",
    ],
    Verdict.SUSPICIOUS: [
        "Hold the message for analyst review before release.",
        "Verify the request with the purported sender via a known-good channel (not by replying).",
        "Monitor for follow-up messages from the same sender, domain or infrastructure.",
    ],
    Verdict.CLEAN: [
        "No strong phishing indicators found. Release if the business context checks out.",
    ],
}


def iocs(sample):
    malicious_urls = [u for u in sample.urls.all() if u.is_suspicious]
    return {
        "sender_address": sample.from_address,
        "reply_to": sample.reply_to,
        "return_path": sample.return_path,
        "origin_ip": sample.origin_ip,
        "message_id": sample.message_id,
        "urls": sorted({u.unwrapped_url or u.url for u in malicious_urls}),
        "domains": sorted({u.domain for u in malicious_urls if u.domain}),
        "attachments": [{"filename": a.filename, "md5": a.md5, "sha1": a.sha1, "sha256": a.sha256}
                        for a in sample.attachments.all()],
    }


def build_report(sample):
    findings = list(sample.findings.all())
    by_category = defaultdict(list)
    for f in findings:
        by_category[f.get_category_display()].append(f)
    severity_counts = {s.value: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    auth = sample.authentication or {}
    top = list(dict.fromkeys(f.title for f in sorted(findings, key=lambda f: (SEVERITY_ORDER.index(f.severity),
                                                                               -f.score))))[:5]

    return {
        "report_generated_at": timezone.now().isoformat(),
        "case_reference": sample.case_reference,
        "sample": {
            "id": str(sample.id), "original_filename": sample.original_filename, "file_type": sample.file_type,
            "sha256": sample.file_sha256, "size": sample.file_size, "uploaded_by": sample.uploaded_by.get_username(),
            "uploaded_at": sample.created_at.isoformat(),
            "analyzed_at": sample.analyzed_at.isoformat() if sample.analyzed_at else None,
            "status": sample.status,
        },
        "verdict": {"verdict": sample.verdict, "label": sample.get_verdict_display(), "risk_score": sample.risk_score,
                    "severity_counts": severity_counts, "key_findings": top},
        "envelope": {
            "subject": sample.subject, "from": sample.from_address, "from_display_name": sample.from_display_name,
            "to": sample.to_addresses, "cc": sample.cc_addresses, "reply_to": sample.reply_to,
            "return_path": sample.return_path, "message_id": sample.message_id,
            "date": sample.sent_date.isoformat() if sample.sent_date else None,
        },
        "routing": {"origin_ip": sample.origin_ip,
                    "hops": [{k: h.get(k) for k in ("hop", "from", "from_ip", "by", "with", "timestamp",
                                                     "delay_seconds")} for h in sample.received_hops]},
        "authentication": {
            "spf": auth.get("spf"), "dkim": {k: v for k, v in (auth.get("dkim") or {}).items() if k != "signatures"},
            "dmarc": auth.get("dmarc"), "dmarc_alignment_pass": auth.get("dmarc_alignment_pass"),
            "authserv_id": auth.get("authserv_id"), "live": auth.get("live"),
        },
        "findings": {cat: [{"severity": f.severity, "title": f.title, "description": f.description,
                            "score": f.score, "evidence": f.evidence} for f in items]
                     for cat, items in by_category.items()},
        "attachments": [{"filename": a.filename, "content_type": a.content_type, "detected_type": a.detected_type,
                         "size": a.size, "md5": a.md5, "sha1": a.sha1, "sha256": a.sha256,
                         "yara": [m["rule"] for m in a.yara_matches],
                         "virustotal": {k: a.virustotal.get(k) for k in ("malicious", "suspicious", "permalink",
                                                                         "popular_threat_label")}
                         if a.virustotal.get("found") else None,
                         "suspicious": a.is_suspicious} for a in sample.attachments.all()],
        "urls": [{"url": u.url, "unwrapped_url": u.unwrapped_url, "domain": u.domain, "source": u.source,
                  "anchor_text": u.anchor_text, "indicators": [i["detail"] for i in u.indicators if i["score"]],
                  "virustotal": {k: u.virustotal.get(k) for k in ("malicious", "suspicious", "permalink")}
                  if u.virustotal.get("found") else None,
                  "suspicious": u.is_suspicious} for u in sample.urls.all()],
        "virustotal": sample.virustotal_summary,
        "iocs": iocs(sample),
        "recommendations": RECOMMENDATIONS.get(sample.verdict, []),
        "notes": sample.notes,
    }


def _md_escape(text):
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def render_markdown(report):
    r, v, e = report, report["verdict"], report["envelope"]
    lines = [
        f"# Phishing Investigation Report — {v['label']} ({v['risk_score']}/100)",
        "",
        f"- **Case:** {r['case_reference'] or '—'}",
        f"- **Sample:** `{r['sample']['original_filename']}` (SHA-256 `{r['sample']['sha256']}`)",
        f"- **Analyzed:** {r['sample']['analyzed_at'] or 'in progress'} by {r['sample']['uploaded_by']}",
        "",
        "## Key findings",
        *([f"- {t}" for t in v["key_findings"]] or ["- None"]),
        "",
        "## Message",
        "| Field | Value |", "|---|---|",
        *[f"| {k} | {_md_escape(val if not isinstance(val, list) else ', '.join(val))} |" for k, val in (
            ("Subject", e["subject"]), ("From", f"{e['from_display_name']} <{e['from']}>"), ("To", e["to"]),
            ("Reply-To", e["reply_to"]), ("Return-Path", e["return_path"]), ("Date", e["date"]),
            ("Message-ID", e["message_id"]))],
        "",
        "## Authentication",
        f"- SPF: **{(r['authentication']['spf'] or {}).get('result', 'none')}** "
        f"(aligned: {(r['authentication']['spf'] or {}).get('aligned')})",
        "- DKIM: " + ", ".join(f"**{d.get('result')}** {d.get('domain', '')}"
                               for d in (r["authentication"]["dkim"] or {}).get("results", [])),
        f"- DMARC: **{(r['authentication']['dmarc'] or {}).get('result', 'none')}** — alignment "
        f"{'pass' if r['authentication']['dmarc_alignment_pass'] else 'fail'}",
        "",
        "## Received chain (origin → destination)",
        f"Originating IP: `{r['routing']['origin_ip'] or 'unknown'}`",
        "", "| # | From | IP | By | Time | Delay |", "|---|---|---|---|---|---|",
        *[f"| {h['hop']} | {_md_escape(h['from'])[:60]} | {h['from_ip']} | {_md_escape(h['by'])[:50]} | "
          f"{h['timestamp'] or ''} | {'' if h['delay_seconds'] is None else str(h['delay_seconds']) + 's'} |"
          for h in r["routing"]["hops"]],
        "",
        "## Findings",
    ]
    for category, items in r["findings"].items():
        lines += ["", f"### {category}"]
        lines += [f"- **[{f['severity'].upper()}]** {f['title']}" + (f" — {f['description']}" if f["description"] else "")
                  for f in items]
    lines += ["", "## Attachments"]
    if r["attachments"]:
        lines += ["| File | Type | Size | SHA-256 | YARA | VT |", "|---|---|---|---|---|---|"]
        for a in r["attachments"]:
            vt = f"{a['virustotal']['malicious']} malicious" if a["virustotal"] else "—"
            lines.append(f"| {_md_escape(a['filename'])} | {a['detected_type']} | {a['size']} | `{a['sha256']}` | "
                         f"{', '.join(a['yara']) or '—'} | {vt} |")
    else:
        lines.append("None")
    lines += ["", "## Suspicious URLs"]
    sus = [u for u in r["urls"] if u["suspicious"]]
    lines += [f"- `{(u['unwrapped_url'] or u['url']).replace('http', 'hxxp', 1)}` — {'; '.join(u['indicators'])}"
              for u in sus] or ["None"]
    lines += ["", "## Indicators of compromise", "```json"]
    lines += [json.dumps(r["iocs"], indent=2).replace("http", "hxxp"), "```", "", "## Recommended actions"]
    lines += [f"{i}. {rec}" for i, rec in enumerate(r["recommendations"], 1)]
    if r["notes"]:
        lines += ["", "## Analyst notes", r["notes"]]
    return "\n".join(lines) + "\n"


def render_html(report):
    return render_to_string("forensics/report.html", {"r": report})
