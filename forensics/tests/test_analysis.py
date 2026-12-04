"""Unit tests for parsers and analyzers (no DB, no network)."""
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase, override_settings

from forensics.analysis import attachments, domains, headers, urls, virustotal, yara_scan
from forensics.analysis.auth import analyze_authentication, parse_authentication_results
from forensics.analysis.spoofing import analyze_spoofing
from forensics.parsers import EmailParseError, parse_email
from forensics.parsers.msg import OLE_MAGIC, parse_msg

from . import factories


def titles(findings):
    return [f.title for f in findings]


class ParserTests(SimpleTestCase):
    def test_eml_envelope_and_attachments(self):
        parsed = parse_email(factories.phishing_eml(), "eml")
        self.assertEqual(parsed.from_parsed, ("PayPal Security (service@paypal.com)", "service@paypa1-secure.xyz"))
        self.assertEqual(parsed.reply_to, "paypal.resolution.center@gmail.com")
        self.assertEqual(parsed.return_path, "bounce@paypa1-secure.xyz")
        self.assertEqual(len(parsed.get_all("Received")), 2)
        self.assertIn("Unusual activity", parsed.body_text)
        self.assertIn("safelinks", parsed.body_html)
        self.assertEqual([a.filename for a in parsed.attachments], ["Invoice.pdf.html", "statement.zip"])

    def test_empty_and_garbage_rejected(self):
        with self.assertRaises(EmailParseError):
            parse_email(b"   ", "eml")
        with self.assertRaises(EmailParseError):
            parse_msg(b"not an ole file")

    def test_msg_mapping_with_transport_headers(self):
        from email.message import Message

        header = Message()
        header["From"] = "Evil <evil@bad.example>"
        header["Received"] = "from x ([45.1.2.3]) by y; Tue, 01 Dec 2026 10:00:00 +0000"
        att = SimpleNamespace(longFilename="a.exe", shortFilename="A~1.EXE", mimetype=None, data=b"MZ...")
        fake = mock.MagicMock(header=header, body="hello", htmlBody=b"<p>hi</p>", attachments=[att])
        with mock.patch("extract_msg.openMsg", return_value=fake):
            parsed = parse_msg(OLE_MAGIC + b"\x00" * 100)
        self.assertEqual(parsed.from_parsed[1], "evil@bad.example")
        self.assertEqual(parsed.body_html, "<p>hi</p>")
        self.assertEqual(parsed.attachments[0].filename, "a.exe")
        self.assertEqual(parsed.attachments[0].data, b"MZ...")
        fake.close.assert_called_once()


class HeaderTests(SimpleTestCase):
    def test_received_chain_order_and_origin(self):
        result, findings = headers.analyze_headers(parse_email(factories.phishing_eml(), "eml"))
        hops = result["hops"]
        self.assertEqual(hops[0]["from_ip"], "45.155.205.233")  # origin first
        self.assertEqual(hops[1]["delay_seconds"], 7)
        self.assertEqual(result["origin_ip"], "45.155.205.233")
        self.assertTrue(any("PHPMailer" in t for t in titles(findings)))

    def test_backwards_hop_and_missing_received(self):
        from forensics.parsers.base import ParsedEmail

        parsed = ParsedEmail(headers=[
            ("Received", "from b ([8.8.4.4]) by c; Tue, 01 Dec 2026 09:00:00 +0000"),
            ("Received", "from a ([8.8.8.8]) by b; Tue, 01 Dec 2026 10:00:00 +0000"),
            ("From", "x@y.com"), ("From", "z@w.com"),
        ])
        _, findings = headers.analyze_headers(parsed)
        self.assertTrue(any("before the previous hop" in t for t in titles(findings)))
        self.assertIn("Multiple From headers", titles(findings))
        _, findings = headers.analyze_headers(ParsedEmail(headers=[("From", "x@y.com")]))
        self.assertIn("No Received headers", titles(findings))


@override_settings(ENABLE_DNS_LOOKUPS=False)
class AuthTests(SimpleTestCase):
    def test_parse_authentication_results(self):
        ar = parse_authentication_results(
            "mx.google.com; dkim=pass header.i=@a.com header.s=s1 header.b=abc; "
            "spf=softfail (google.com: domain of x@b.com does not designate 1.2.3.4) smtp.mailfrom=x@b.com; "
            "dmarc=fail (p=QUARANTINE sp=NONE dis=QUARANTINE) header.from=a.com")
        self.assertEqual(ar["authserv_id"], "mx.google.com")
        self.assertEqual([(r["method"], r["result"]) for r in ar["results"]],
                         [("dkim", "pass"), ("spf", "softfail"), ("dmarc", "fail")])
        self.assertEqual(ar["results"][1]["props"]["smtp.mailfrom"], "x@b.com")

    def test_phishing_auth_failures(self):
        summary, findings = analyze_authentication(parse_email(factories.phishing_eml(), "eml"))
        self.assertEqual(summary["spf"]["result"], "fail")
        self.assertEqual(summary["dmarc"]["result"], "fail")
        self.assertFalse(summary["dmarc_alignment_pass"])
        self.assertIn("SPF fail", titles(findings))
        self.assertTrue(any(t.startswith("DMARC fail") for t in titles(findings)))

    def test_clean_auth_relaxed_alignment(self):
        summary, findings = analyze_authentication(parse_email(factories.clean_eml(), "eml"))
        self.assertTrue(summary["spf"]["aligned"])  # bounces@example.com vs example.com
        self.assertTrue(summary["dkim"]["aligned"])  # newsletter.example.com vs example.com (relaxed)
        self.assertTrue(summary["dmarc_alignment_pass"])
        self.assertEqual([f for f in findings if f.score > 0], [])


@override_settings(ENABLE_DNS_LOOKUPS=False)
class SpoofingTests(SimpleTestCase):
    def test_phishing_spoofing_indicators(self):
        parsed = parse_email(factories.phishing_eml(), "eml")
        summary, _ = analyze_authentication(parsed)
        t = titles(analyze_spoofing(parsed, summary))
        self.assertIn("Display name contains a different email address", t)
        self.assertIn("Display name impersonates 'paypal'", t)
        self.assertIn("Sender domain imitates 'paypal'", t)
        self.assertIn("Reply-To points to a different domain", t)
        self.assertIn("Urgency / credential-lure language", t)

    def test_cousin_domain_bec(self):
        from forensics.parsers.base import ParsedEmail

        parsed = ParsedEmail(headers=[("From", "CEO <ceo@victlm-corp.com>"), ("To", "cfo@victim-corp.com")])
        t = titles(analyze_spoofing(parsed, {}))
        self.assertIn("Sender domain is a lookalike of the recipient's domain", t)

    def test_clean_has_no_spoofing(self):
        parsed = parse_email(factories.clean_eml(), "eml")
        summary, _ = analyze_authentication(parsed)
        self.assertEqual(analyze_spoofing(parsed, summary), [])


class DomainTests(SimpleTestCase):
    def test_lookalikes(self):
        self.assertEqual(domains.lookalike_brand("paypa1.com")[0], "paypal")
        self.assertEqual(domains.lookalike_brand("xn--pypal-4ve.com")[0], "paypal")  # Cyrillic а
        self.assertEqual(domains.lookalike_brand("login.microsoft.com.verify-acct.ru")[0], "microsoft")
        self.assertIsNone(domains.lookalike_brand("paypal.com"))
        self.assertIsNone(domains.lookalike_brand("purchase.com"))  # contains 'chase' but not a lookalike

    def test_alignment(self):
        self.assertTrue(domains.domains_aligned("mail.example.co.uk", "example.co.uk"))
        self.assertFalse(domains.domains_aligned("example.co.uk", "other.co.uk"))
        self.assertFalse(domains.domains_aligned("a.example.com", "example.com", strict=True))


class URLTests(SimpleTestCase):
    def test_anchor_mismatch_and_unwrap(self):
        rows = urls.collect_urls(parse_email(factories.phishing_eml(), "eml"))
        by_url = {r["url"]: r for r in rows}
        mismatch = by_url["http://paypa1-secure.xyz/login"]
        self.assertIn("anchor_mismatch", [i["indicator"] for i in mismatch["indicators"]])
        self.assertTrue(mismatch["is_suspicious"])
        wrapped = next(r for r in rows if "safelinks" in r["url"])
        self.assertEqual(wrapped["unwrapped_url"], "https://bit.ly/3xYz")
        self.assertEqual(wrapped["domain"], "bit.ly")
        legit = by_url["https://www.paypal.com/help"]
        self.assertFalse(legit["is_suspicious"])

    def test_userinfo_trick_and_script_uri(self):
        ind, host = urls.assess_url("https://www.paypal.com@45.155.205.233/login")
        self.assertEqual(host, "45.155.205.233")
        self.assertIn("userinfo", [i["indicator"] for i in ind])
        ind, _ = urls.assess_url("javascript:alert(1)")
        self.assertEqual(ind[0]["indicator"], "script_uri")

    def test_form_action_and_meta_refresh(self):
        links = urls.extract_from_html('<meta http-equiv="refresh" content="0; url=https://evil.example/x">'
                                       '<form action="https://evil.example/p.php"></form>')
        self.assertIn(("https://evil.example/x", "", "meta"), links)
        self.assertIn(("https://evil.example/p.php", "", "form"), links)

    def test_pdf_uri(self):
        self.assertIn("https://evil.example/doc", urls.extract_from_bytes(b"%PDF-1.4 << /URI (https://evil.example/doc) >>"))


class AttachmentTests(SimpleTestCase):
    def test_hashes(self):
        h = attachments.hashes(b"abc")
        self.assertEqual(h["md5"], "900150983cd24fb0d6963f7d28e17f72")
        self.assertEqual(h["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_triage(self):
        detected, f = attachments.triage("invoice.pdf.exe", "application/octet-stream", b"MZ" + b"\x00" * 100)
        self.assertEqual(detected, "pe")
        self.assertTrue(any("Double extension" in x.title for x in f))
        self.assertTrue(any(x.severity == "critical" for x in f))
        _, f = attachments.triage("report.pdf", "application/pdf", b"MZ" + b"\x00" * 100)
        self.assertTrue(any("Extension mismatch" in x.title for x in f))
        _, f = attachments.triage("statement.zip", "application/zip", factories.zip_with(["a/run.js"]))
        self.assertTrue(any("Archive contains risky files" in x.title for x in f))
        detected, f = attachments.triage("photo.png", "image/png", b"\x89PNG\r\n" + b"\x00" * 10)
        self.assertEqual((detected, f), ("png", []))


class YaraTests(SimpleTestCase):
    def test_bundled_rules_compile_and_match(self):
        self.assertEqual(yara_scan.compile_errors(), [])
        rules = {m["rule"] for m in yara_scan.scan_bytes(factories.SMUGGLING_HTML)}
        self.assertIn("HTML_Smuggling", rules)
        rules = {m["rule"] for m in yara_scan.scan_bytes(factories.PHISH_FORM_HTML)}
        self.assertIn("HTML_Credential_Harvest_Form", rules)
        self.assertIn("HTML_Brand_Login_Page", rules)
        self.assertEqual(yara_scan.scan_bytes(b"hello world"), [])


class VirusTotalClientTests(SimpleTestCase):
    def _client(self, status, payload=None):
        resp = mock.Mock(status_code=status, ok=200 <= status < 300)
        resp.json.return_value = payload or {}
        session = mock.Mock()
        session.get.return_value = resp
        return virustotal.VirusTotalClient(api_key="k", min_interval=0, timeout=1, session=session), session

    def test_file_report_summary(self):
        payload = {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 0, "undetected": 60},
            "last_analysis_results": {"EngA": {"category": "malicious"}, "EngB": {"category": "undetected"}},
            "popular_threat_classification": {"suggested_threat_label": "trojan.agenttesla"},
            "names": ["invoice.exe"]}}}
        client, session = self._client(200, payload)
        r = client.file_report("a" * 64)
        self.assertEqual((r["malicious"], r["flagged_by"], r["popular_threat_label"]), (7, ["EngA"], "trojan.agenttesla"))
        self.assertEqual(session.get.call_args.kwargs["headers"], {"x-apikey": "k"})
        self.assertEqual(virustotal.verdict_from(r), ("critical", 45))

    def test_not_found_and_url_id(self):
        client, session = self._client(404)
        r = client.url_report("http://example.com/")
        self.assertFalse(r["found"])
        self.assertTrue(session.get.call_args.args[0].endswith("/urls/aHR0cDovL2V4YW1wbGUuY29tLw"))

    def test_bad_key(self):
        client, _ = self._client(401)
        with self.assertRaises(virustotal.VirusTotalError):
            client.domain_report("example.com")


class LiveAuthTests(SimpleTestCase):
    @override_settings(ENABLE_DNS_LOOKUPS=True)
    def test_dns_failure_is_not_reported_as_missing_record(self):
        import dns.resolver

        with mock.patch("dns.resolver.resolve", side_effect=dns.resolver.NoNameservers()):
            summary, findings = analyze_authentication(parse_email(factories.clean_eml(), "eml"))
        self.assertIn("dmarc_record", summary["live"]["errors"])
        self.assertNotIn("dmarc_record", summary["live"])
        self.assertFalse(any("no DMARC record" in f.title for f in findings))

    @override_settings(ENABLE_DNS_LOOKUPS=True)
    def test_missing_dmarc_record_flagged(self):
        import dns.resolver

        with mock.patch("dns.resolver.resolve", side_effect=dns.resolver.NXDOMAIN()):
            _, findings = analyze_authentication(parse_email(factories.phishing_eml(), "eml"))
        self.assertTrue(any("publishes no DMARC record" in f.title for f in findings))
