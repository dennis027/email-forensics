"""Hosted-deployment features: sign-in tokens, summary, health, in-process jobs, demo boot, CORS."""
import os
import shutil
import tempfile
import threading
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from config.celery import app as celery_app
from forensics import jobs
from forensics.models import EmailSample, SignInToken

MEDIA = tempfile.mkdtemp(prefix="forensics-hosted-media-")
DEMO_DIR = Path(__file__).resolve().parents[2] / "demo" / "emails"


@override_settings(MEDIA_ROOT=MEDIA, ENABLE_DNS_LOOKUPS=False, VIRUSTOTAL_API_KEY="")
class HostedTests(TestCase):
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
        cache.clear()
        self.user = get_user_model().objects.create_user("analyst", password="pw-analyst-1")
        self.client = APIClient()

    def login(self, password="pw-analyst-1"):
        return self.client.post("/api/auth/login/", {"username": "analyst", "password": password}, format="json")

    # --- sign-in tokens ---------------------------------------------------------------
    def test_login_issues_bearer_token_that_authenticates(self):
        res = self.login()
        self.assertEqual(res.status_code, 200)
        key = res.json()["token"]
        self.assertFalse(SignInToken.objects.filter(key_hash=key).exists())  # only the hash is stored
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {key}")
        me = self.client.get("/api/auth/me/")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["username"], "analyst")

    def test_wrong_password_and_throttle(self):
        self.assertEqual(self.login("nope").status_code, 400)
        codes = [self.login("nope").status_code for _ in range(12)]
        self.assertIn(429, codes)

    def test_logout_revokes_only_that_sign_in(self):
        a, b = self.login().json()["token"], self.login().json()["token"]
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {a}")
        self.assertEqual(self.client.post("/api/auth/logout/").status_code, 204)
        self.assertEqual(self.client.get("/api/auth/me/").status_code, 401)
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {b}")
        self.assertEqual(self.client.get("/api/auth/me/").status_code, 200)

    def test_expired_token_is_rejected(self):
        key = self.login().json()["token"]
        SignInToken.objects.update(expires_at=timezone.now() - timedelta(minutes=1))
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {key}")
        self.assertEqual(self.client.get("/api/auth/me/").status_code, 401)

    # --- health, summary, CORS ----------------------------------------------------------
    def test_health_is_public(self):
        self.assertEqual(self.client.get("/api/health/").json(), {"status": "ok"})

    @override_settings(CORS_ALLOWED_ORIGINS=["https://dennis027.github.io"])
    def test_cors_allows_configured_origin_only(self):
        ok = self.client.get("/api/health/", HTTP_ORIGIN="https://dennis027.github.io")
        self.assertEqual(ok["Access-Control-Allow-Origin"], "https://dennis027.github.io")
        bad = self.client.get("/api/health/", HTTP_ORIGIN="https://evil.example")
        self.assertNotIn("Access-Control-Allow-Origin", bad)

    # --- demo boot, summary, recovery ----------------------------------------------------
    @override_settings(DEMO_EMAILS_DIR=DEMO_DIR)
    def test_hosted_boot_seeds_idempotently_and_restores_lost_evidence(self):
        env = {"ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "admin-pw-123", "DEMO_USERNAME": "demo",
               "DEMO_PASSWORD": "demo-pw-123"}
        with mock.patch.dict(os.environ, env):
            call_command("hosted_boot", stdout=open(os.devnull, "w"))
            call_command("hosted_boot", stdout=open(os.devnull, "w"))
        User = get_user_model()
        self.assertTrue(User.objects.get(username="admin").is_staff)
        demo = User.objects.get(username="demo")
        self.assertFalse(demo.is_staff)
        seeded = EmailSample.objects.filter(uploaded_by=demo)
        self.assertEqual(seeded.count(), len(list(DEMO_DIR.glob("*.eml"))))
        self.assertTrue(all(s.status == EmailSample.Status.QUEUED for s in seeded))

        # Disk wiped (hosted restart): the next boot restores the file from the image.
        sample = seeded.first()
        sample.file.storage.delete(sample.file.name)
        with mock.patch.dict(os.environ, env):
            call_command("hosted_boot", stdout=open(os.devnull, "w"))
        self.assertTrue(sample.file.storage.exists(sample.file.name))

        # Recovery analyses everything that is queued.
        with override_settings(INPROCESS_TASKS=False):
            jobs.recover()
        verdicts = dict(EmailSample.objects.filter(uploaded_by=demo).values_list("original_filename", "verdict"))
        self.assertEqual(verdicts["01-paypal-credential-phish-with-payload.eml"], "malicious")
        self.assertEqual(verdicts["05-legitimate-newsletter.eml"], "clean")
        self.assertIn(verdicts["04-ceo-fraud-bec.eml"], ("suspicious", "phishing"))

        self.client.force_authenticate(demo)
        summary = self.client.get("/api/emails/summary/").json()
        self.assertEqual(summary["total"], seeded.count())
        self.assertEqual(summary["by_status"], {"completed": seeded.count()})

    def test_recover_fails_samples_whose_file_is_gone(self):
        s = EmailSample.objects.create(uploaded_by=self.user, original_filename="x.eml", file_type="eml",
                                       file="evidence/emails/zz/missing", file_sha256="0" * 64, file_size=1,
                                       status=EmailSample.Status.ANALYZING)
        jobs.recover()
        s.refresh_from_db()
        self.assertEqual(s.status, EmailSample.Status.FAILED)
        self.assertIn("Upload it again", s.error)
        self.client.force_authenticate(self.user)
        res = self.client.post(f"/api/emails/{s.pk}/reanalyze/")
        self.assertEqual(res.status_code, 409)

    @override_settings(INPROCESS_TASKS=True)
    def test_inprocess_enqueue_runs_on_background_thread(self):
        seen = {}
        done = threading.Event()

        def task(x):
            seen["x"], seen["thread"] = x, threading.current_thread().name
            done.set()

        jobs.enqueue(task, 42)
        self.assertTrue(done.wait(5))
        self.assertEqual(seen["x"], 42)
        self.assertTrue(seen["thread"].startswith("analysis"))


class CrossEmailViewTests(TestCase):
    def setUp(self):
        from django.contrib.auth import get_user_model
        from forensics.models import Attachment, EmailSample, ExtractedURL

        User = get_user_model()
        self.me = User.objects.create_user("me", password="pw-me-123456")
        other = User.objects.create_user("other", password="pw-other-1234")
        def mk(user, case, verdict, ip, url_domain, sha):
            e = EmailSample.objects.create(uploaded_by=user, case_reference=case, original_filename="x.eml",
                                           file_type="eml", file_sha256="0" * 64, file_size=1, status="completed",
                                           verdict=verdict, risk_score={"malicious": 90, "clean": 0}.get(verdict, 50),
                                           origin_ip=ip, from_address="a@evil.example")
            ExtractedURL.objects.create(email=e, url=f"https://{url_domain}/x", domain=url_domain,
                                        registered_domain=url_domain, source="html", is_suspicious=True)
            Attachment.objects.create(email=e, filename="inv.html", size=1, md5="m", sha1="s", sha256=sha,
                                      is_suspicious=verdict == "malicious")
            return e
        self.e1 = mk(self.me, "C-1", "malicious", "203.0.113.5", "evil.example", "a" * 64)
        self.e2 = mk(self.me, "C-1", "phishing", "203.0.113.5", "evil.example", "b" * 64)
        self.e3 = mk(self.me, "", "clean", "198.51.100.1", "good.example", "c" * 64)
        mk(other, "C-1", "malicious", "203.0.113.5", "evil.example", "a" * 64)  # someone else's: never counted
        self.client.force_login(self.me)

    def test_cases_group_only_my_emails(self):
        rows = {r["case_reference"]: r for r in self.client.get("/api/cases/").json()["results"]}
        self.assertEqual(rows["C-1"]["total"], 2)
        self.assertEqual(rows["C-1"]["worst_verdict"], "malicious")
        self.assertEqual(rows["C-1"]["by_verdict"]["phishing"], 1)
        self.assertEqual(rows[""]["total"], 1)

    def test_indicators_count_shared_values_and_pivot_to_emails(self):
        body = self.client.get("/api/indicators/", {"type": "domain"}).json()
        top = body["results"][0]
        self.assertEqual((top["value"], top["emails"], top["worst_verdict"]), ("evil.example", 2, "malicious"))
        self.assertEqual(body["counts"]["domain"], 2)
        shared = self.client.get("/api/indicators/", {"type": "ip", "shared": "1"}).json()["results"]
        self.assertEqual([r["value"] for r in shared], ["203.0.113.5"])
        self.assertEqual(self.client.get("/api/indicators/", {"type": "nope"}).status_code, 400)
        ids = {r["id"] for r in self.client.get("/api/emails/", {"domain": "evil.example"}).json()["results"]}
        self.assertEqual(ids, {str(self.e1.id), str(self.e2.id)})
        ids = {r["id"] for r in self.client.get("/api/emails/", {"attachment_sha256": "a" * 64}).json()["results"]}
        self.assertEqual(ids, {str(self.e1.id)})

    def test_attachments_list_scoped_and_filtered(self):
        rows = self.client.get("/api/attachments/").json()["results"]
        self.assertEqual(len(rows), 3)
        flagged = self.client.get("/api/attachments/", {"flagged": "1"}).json()["results"]
        self.assertEqual([r["email_id"] for r in flagged], [str(self.e1.id)])
