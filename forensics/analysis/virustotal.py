"""VirusTotal v3 lookups (hash / URL / domain reputation).

By design this only *looks up* indicators: nothing is uploaded, because files submitted to VirusTotal become
available to other VT customers – a confidentiality risk for evidence (and may tip off the attacker).
"""
import base64
import logging
import time

import requests
from django.conf import settings

log = logging.getLogger(__name__)
API = "https://www.virustotal.com/api/v3"


class VirusTotalError(Exception):
    pass


class VirusTotalClient:
    def __init__(self, api_key=None, min_interval=None, timeout=None, session=None):
        self.api_key = api_key if api_key is not None else settings.VIRUSTOTAL_API_KEY
        self.min_interval = settings.VIRUSTOTAL_MIN_INTERVAL if min_interval is None else min_interval
        self.timeout = timeout or settings.VIRUSTOTAL_TIMEOUT
        self.session = session or requests.Session()
        self._last = 0.0

    @property
    def enabled(self):
        return bool(self.api_key)

    def _get(self, path):
        wait = self.min_interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        for attempt in range(3):
            self._last = time.monotonic()
            resp = self.session.get(f"{API}{path}", headers={"x-apikey": self.api_key}, timeout=self.timeout)
            if resp.status_code == 404:
                return None
            if resp.status_code == 429 and attempt < 2:
                time.sleep(max(self.min_interval, 15) * (attempt + 1))
                continue
            if resp.status_code == 401:
                raise VirusTotalError("VirusTotal rejected the API key")
            if not resp.ok:
                raise VirusTotalError(f"VirusTotal HTTP {resp.status_code}")
            return resp.json()
        raise VirusTotalError("VirusTotal rate limit exceeded")

    @staticmethod
    def _summarize(payload, kind, ident):
        if payload is None:
            return {"found": False, "kind": kind, "id": ident}
        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        results = attrs.get("last_analysis_results", {})
        flagged = sorted(engine for engine, r in results.items() if r.get("category") in ("malicious", "suspicious"))
        gui_kind = {"file": "file", "url": "url", "domain": "domain"}[kind]
        return {
            "found": True, "kind": kind, "id": ident,
            "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0), "undetected": stats.get("undetected", 0),
            "reputation": attrs.get("reputation"),
            "names": attrs.get("names", [])[:5] if kind == "file" else None,
            "type_description": attrs.get("type_description"),
            "popular_threat_label": attrs.get("popular_threat_classification", {}).get("suggested_threat_label"),
            "categories": attrs.get("categories") if kind != "file" else None,
            "creation_date": attrs.get("creation_date"),
            "last_analysis_date": attrs.get("last_analysis_date"),
            "flagged_by": flagged[:15],
            "permalink": f"https://www.virustotal.com/gui/{gui_kind}/{ident}",
        }

    def file_report(self, sha256):
        return self._summarize(self._get(f"/files/{sha256}"), "file", sha256)

    def url_report(self, url):
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        summary = self._summarize(self._get(f"/urls/{url_id}"), "url", url_id)
        summary["url"] = url
        return summary

    def domain_report(self, domain):
        return self._summarize(self._get(f"/domains/{domain}"), "domain", domain)


def verdict_from(summary):
    if not summary or not summary.get("found"):
        return None
    malicious, suspicious = summary.get("malicious", 0), summary.get("suspicious", 0)
    if malicious >= 5:
        return "critical", 45
    if malicious >= 2:
        return "high", 30
    if malicious == 1 or suspicious >= 2:
        return "medium", 12
    return None
