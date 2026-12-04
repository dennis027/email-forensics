"""Prepare the hosted demo: accounts and bundled demo emails. Safe to run on every boot.

- Admin (staff) and demo (non-staff) accounts from the environment; passwords are reset to
  the configured values on each boot, so the environment is the source of truth.
- The emails in DEMO_EMAILS_DIR are owned by the demo account. Missing samples are created
  and queued for analysis. When the hosted disk was wiped, the original file is restored
  from the image, but only if its SHA-256 still matches the one recorded at upload.
"""
import hashlib
import os

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.files.base import ContentFile
from django.core.management.base import BaseCommand
from django.db import transaction

from forensics.models import EmailSample
from forensics.parsers.msg import OLE_MAGIC


class Command(BaseCommand):
    help = "Create the admin/demo accounts and seed the demo emails (hosted deployment)."

    def handle(self, *args, **opts):
        User = get_user_model()
        admin = self._account(User, "ADMIN", staff=True)
        demo = self._account(User, "DEMO", staff=False)
        owner = demo or admin
        if owner is None:
            self.stdout.write("No ADMIN_/DEMO_ accounts configured; skipping demo emails.")
            return
        self._seed(owner)

    def _account(self, User, prefix, *, staff):
        username, password = os.environ.get(f"{prefix}_USERNAME"), os.environ.get(f"{prefix}_PASSWORD")
        if not (username and password):
            return None
        user, created = User.objects.get_or_create(username=username)
        user.is_staff = user.is_superuser = staff
        user.is_active = True
        user.set_password(password)
        if not staff and not user.first_name:
            user.first_name = "Demo investigator"
        user.save()
        self.stdout.write(f"{'Created' if created else 'Updated'} {'admin' if staff else 'demo'} account {username!r}")
        return user

    @transaction.atomic
    def _seed(self, owner):
        folder = settings.DEMO_EMAILS_DIR
        if not folder.is_dir():
            return
        for path in sorted(folder.iterdir()):
            if path.suffix.lower() not in (".eml", ".msg"):
                continue
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            sample = EmailSample.objects.filter(file_sha256=digest, uploaded_by=owner).first()
            if sample is None:
                sample = EmailSample(uploaded_by=owner, original_filename=path.name, case_reference="DEMO-2026-001",
                                     notes="Bundled demo sample.",
                                     file_type=EmailSample.FileType.MSG if data[:8] == OLE_MAGIC else EmailSample.FileType.EML,
                                     file_sha256=digest, file_size=len(data))
                sample.file.save(digest, ContentFile(data), save=False)
                sample.save()  # status "queued": the web process picks it up (jobs.recover)
                self.stdout.write(f"Seeded {path.name}")
            elif not sample.file.storage.exists(sample.file.name):
                # The temporary disk was wiped: restore the evidence, verified against the recorded hash.
                sample.file.save(digest, ContentFile(data), save=True)
                self.stdout.write(f"Restored evidence for {path.name}")
