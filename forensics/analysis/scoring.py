"""Combine findings into a 0-100 risk score and verdict.

Scores are summed with diminishing returns (each successive finding counts 80% of the previous weight), so many
weak signals can't outweigh one strong one, and a single strong signal isn't diluted.
"""
from ..models import Verdict

DECAY = 0.8
CONFIRMED_MALWARE_CATEGORIES = {"attachment", "yara", "virustotal"}


def risk_score(scores):
    total = sum(s * DECAY ** i for i, s in enumerate(sorted(scores, reverse=True)))
    return min(100, round(total))


def verdict_for(score, findings):
    """MALICIOUS is reserved for a confirmed malicious payload (critical attachment / YARA / VirusTotal finding);
    credential phishing without a payload tops out at PHISHING however high the score."""
    if any(f.severity == "critical" and f.category in CONFIRMED_MALWARE_CATEGORIES for f in findings):
        return Verdict.MALICIOUS
    if score >= 45:
        return Verdict.PHISHING
    if score >= 20:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN


def rescore(sample):
    findings = list(sample.findings.all())
    sample.risk_score = risk_score([f.score for f in findings])
    sample.verdict = verdict_for(sample.risk_score, findings)
    return sample.risk_score, sample.verdict
