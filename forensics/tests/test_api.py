"""End-to-end API tests: upload -> Celery pipeline (eager) -> results & reports."""
import shutil
import tempfile
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from config.celery import app as celery_app
from forensics.models import EmailSample

from . import factories

MEDIA = tempfile.mkdtemp(prefix="forensics-test-media-")


@override_settings(MEDIA_ROOT=MEDIA, ENABLE_DNS_LOOKUPS=False, VIRUSTOTAL_API_KEY="")
class EmailAPITests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        celery_app.conf.task_always_eager = True
        celery_app.conf.task_eager_propagates = True

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        shutil.rmtree(MEDIA, ignore_errors=True)

    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user("analyst", password="pw")
        self.other = User.objects.create_user("other", password="pw")
        self.client = APIClient()
        self.client.force_authenticate(self.user)

    def upload(self, data, name="sample.eml", **extra):
        with self.captureOnCommitCallbacks(execute=True):
            resp = self.client.post("/api/emails/", {"file": SimpleUploadedFile(name, data), **extra},
                                    format="multipart")
        return resp

    def test_requires_auth(self):
        self.assertEqual(APIClient().get("/api/emails/").status_code, 401)

    def test_phishing_pipeline(self):
        resp = self.upload(factories.phishing_eml(), case_reference="IR-2026-001")
        self.assertEqual(resp.status_code, 202, resp.content)
        sample = EmailSample.objects.get(pk=resp.data["id"])
        self.assertEqual(sample.status, "completed", sample.error)
        self.assertEqual(sample.verdict, "malicious")  # zip carries an executable payload
        self.assertGreaterEqual(sample.risk_score, 75)
        self.assertEqual(sample.origin_ip, "45.155.205.233")
        self.assertEqual(sample.virustotal_summary, {"enabled": False})

        detail = self.client.get(f"/api/emails/{sample.id}/").data
        names = {a["filename"]: a for a in detail["attachments"]}
        self.assertEqual(len(names["Invoice.pdf.html"]["sha256"]), 64)
        self.assertIn("HTML_Credential_Harvest_Form", [m["rule"] for m in names["Invoice.pdf.html"]["yara_matches"]])
        categories = {f["category"] for f in detail["findings"]}
        self.assertTrue({"auth", "spoofing", "url", "attachment", "yara"} <= categories, categories)
        # The credential form inside the HTML attachment is parsed and its action URL flagged
        collector = next(u for u in detail["urls"] if u["domain"] == "collector.example-kit.top")
        self.assertTrue(collector["is_suspicious"])
        self.assertIn("form_action", [i["indicator"] for i in collector["indicators"]])
        # One finding per destination host, not per URL
        link_titles = [f["title"] for f in detail["findings"] if f["category"] == "url"]
        self.assertEqual(len(link_titles), len(set(link_titles)))

    def test_credential_phish_without_payload_is_phishing(self):
        sample = EmailSample.objects.get(pk=self.upload(factories.phishing_eml(with_payload=False)).data["id"])
        self.assertEqual(sample.verdict, "phishing")
        self.assertGreaterEqual(sample.risk_score, 75)

    def test_clean_pipeline(self):
        resp = self.upload(factories.clean_eml())
        sample = EmailSample.objects.get(pk=resp.data["id"])
        self.assertEqual(sample.verdict, "clean", list(sample.findings.values_list("title", "score")))

    def test_smuggling_is_malicious(self):
        sample = EmailSample.objects.get(pk=self.upload(factories.smuggling_eml()).data["id"])
        self.assertEqual(sample.verdict, "malicious")
        self.assertTrue(sample.findings.filter(title__contains="HTML_Smuggling").exists())

    def test_reports(self):
        sid = self.upload(factories.phishing_eml()).data["id"]
        report = self.client.get(f"/api/emails/{sid}/report/").data
        self.assertEqual(report["routing"]["origin_ip"], "45.155.205.233")
        self.assertTrue(report["recommendations"])
        self.assertIn("paypa1-secure.xyz", report["iocs"]["domains"])

        html = self.client.get(f"/api/emails/{sid}/report/?output=html")
        self.assertEqual(html.status_code, 200)
        body = html.content.decode()
        self.assertIn("Phishing Investigation Report", body)
        self.assertNotIn('href="http://paypa1', body)  # never clickable
        self.assertIn("hxxp://paypa1-secure[.]xyz", body)
        self.assertIn("default-src 'none'", html["Content-Security-Policy"])

        md = self.client.get(f"/api/emails/{sid}/report/?output=md&download=1")
        self.assertIn("# Phishing Investigation Report", md.content.decode())
        self.assertIn("attachment;", md["Content-Disposition"])

        csv = self.client.get(f"/api/emails/{sid}/iocs/?output=csv").content.decode()
        self.assertIn("origin_ip,45.155.205.233", csv)

    def test_validation(self):
        self.assertEqual(self.upload(b"hello", name="x.txt").status_code, 400)
        self.assertEqual(self.upload(b"From: a@b.c\n\nhi", name="x.msg").status_code, 400)
        self.assertEqual(self.upload(b"", name="x.eml").status_code, 400)

    def test_unparseable_marks_failed(self):
        sid = self.upload(b"\x00\x01\x02 binary junk", name="junk.eml").data["id"]
        sample = EmailSample.objects.get(pk=sid)
        self.assertEqual(sample.status, "failed")
        self.assertIn("Parse error", sample.error)
        self.assertEqual(self.client.get(f"/api/emails/{sid}/report/").status_code, 409)

    def test_isolation_between_investigators(self):
        sid = self.upload(factories.clean_eml()).data["id"]
        other = APIClient()
        other.force_authenticate(self.other)
        self.assertEqual(other.get(f"/api/emails/{sid}/").status_code, 404)
        self.assertEqual(other.get("/api/emails/").data["count"], 0)

    def test_reanalyze_and_notes(self):
        sid = self.upload(factories.phishing_eml()).data["id"]
        before = EmailSample.objects.get(pk=sid).findings.count()
        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(self.client.post(f"/api/emails/{sid}/reanalyze/").status_code, 202)
        self.assertEqual(EmailSample.objects.get(pk=sid).findings.count(), before)  # replaced, not duplicated
        resp = self.client.patch(f"/api/emails/{sid}/", {"notes": "User clicked link"}, format="json")
        self.assertEqual(resp.data["notes"], "User clicked link")

    @override_settings(VIRUSTOTAL_API_KEY="test-key", VIRUSTOTAL_MIN_INTERVAL=0)
    def test_virustotal_enrichment(self):
        def fake_file(self, sha256):
            return {"found": True, "kind": "file", "id": sha256, "malicious": 12, "suspicious": 0,
                    "permalink": f"https://www.virustotal.com/gui/file/{sha256}", "flagged_by": ["X"],
                    "popular_threat_label": "trojan.test"}

        def fake_url(self, url):
            return {"found": False, "kind": "url", "id": "x"}

        with mock.patch("forensics.analysis.virustotal.VirusTotalClient.file_report", fake_file), \
                mock.patch("forensics.analysis.virustotal.VirusTotalClient.url_report", fake_url):
            sid = self.upload(factories.phishing_eml()).data["id"]
        sample = EmailSample.objects.get(pk=sid)
        self.assertEqual(sample.verdict, "malicious")
        self.assertTrue(sample.findings.filter(category="virustotal", severity="critical").exists())
        self.assertGreater(sample.virustotal_summary["malicious_hits"], 0)
        self.assertEqual(sample.attachments.first().virustotal["malicious"], 12)

    def test_yara_status_endpoint(self):
        data = self.client.get("/api/yara/").data
        self.assertEqual(data["compile_errors"], [])
        self.assertGreaterEqual(data["rule_count"], 15)
