import uuid

from django.conf import settings
from django.db import models


class Severity(models.TextChoices):
    INFO = "info", "Info"
    LOW = "low", "Low"
    MEDIUM = "medium", "Medium"
    HIGH = "high", "High"
    CRITICAL = "critical", "Critical"


class Verdict(models.TextChoices):
    PENDING = "pending", "Pending"
    CLEAN = "clean", "Likely clean"
    SUSPICIOUS = "suspicious", "Suspicious"
    PHISHING = "phishing", "Likely phishing"
    MALICIOUS = "malicious", "Malicious"


def evidence_path(instance, filename):
    # Content-addressed, extension stripped so nothing under MEDIA_ROOT is directly executable/renderable.
    return f"evidence/emails/{instance.file_sha256[:2]}/{instance.file_sha256}"


def attachment_path(instance, filename):
    return f"evidence/attachments/{instance.sha256[:2]}/{instance.sha256}"


class EmailSample(models.Model):
    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        ANALYZING = "analyzing", "Analyzing"
        ENRICHING = "enriching", "Enriching (VirusTotal)"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"

    class FileType(models.TextChoices):
        EML = "eml", "RFC 822 (.eml)"
        MSG = "msg", "Outlook (.msg)"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="email_samples")
    case_reference = models.CharField(max_length=128, blank=True, db_index=True)
    notes = models.TextField(blank=True)

    original_filename = models.CharField(max_length=255)
    file_type = models.CharField(max_length=3, choices=FileType.choices)
    file = models.FileField(upload_to=evidence_path, max_length=255)
    file_sha256 = models.CharField(max_length=64, db_index=True)
    file_size = models.PositiveIntegerField()

    status = models.CharField(max_length=16, choices=Status.choices, default=Status.QUEUED, db_index=True)
    error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    analyzed_at = models.DateTimeField(null=True, blank=True)

    # Parsed envelope
    subject = models.TextField(blank=True)
    from_address = models.CharField(max_length=512, blank=True, db_index=True)
    from_display_name = models.CharField(max_length=512, blank=True)
    to_addresses = models.JSONField(default=list, blank=True)
    cc_addresses = models.JSONField(default=list, blank=True)
    reply_to = models.CharField(max_length=512, blank=True)
    return_path = models.CharField(max_length=512, blank=True)
    message_id = models.CharField(max_length=998, blank=True)
    sent_date = models.DateTimeField(null=True, blank=True)
    body_text = models.TextField(blank=True)
    body_html = models.TextField(blank=True)

    # Analysis results
    headers = models.JSONField(default=list, blank=True)  # [[name, value], ...] in original order
    received_hops = models.JSONField(default=list, blank=True)
    origin_ip = models.CharField(max_length=64, blank=True)
    authentication = models.JSONField(default=dict, blank=True)
    risk_score = models.PositiveSmallIntegerField(default=0)
    verdict = models.CharField(max_length=16, choices=Verdict.choices, default=Verdict.PENDING, db_index=True)
    virustotal_summary = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.original_filename} ({self.id})"


class Attachment(models.Model):
    email = models.ForeignKey(EmailSample, on_delete=models.CASCADE, related_name="attachments")
    filename = models.CharField(max_length=512, blank=True)
    content_type = models.CharField(max_length=255, blank=True)
    detected_type = models.CharField(max_length=64, blank=True)
    size = models.PositiveIntegerField()
    md5 = models.CharField(max_length=32)
    sha1 = models.CharField(max_length=40)
    sha256 = models.CharField(max_length=64, db_index=True)
    file = models.FileField(upload_to=attachment_path, max_length=255, blank=True)
    yara_matches = models.JSONField(default=list, blank=True)
    virustotal = models.JSONField(default=dict, blank=True)
    is_suspicious = models.BooleanField(default=False)

    class Meta:
        ordering = ["id"]

    def __str__(self):
        return self.filename or self.sha256


class ExtractedURL(models.Model):
    class Source(models.TextChoices):
        TEXT = "text", "Plain-text body"
        HTML = "html", "HTML body"
        ATTACHMENT = "attachment", "Attachment"
        HEADER = "header", "Header"

    email = models.ForeignKey(EmailSample, on_delete=models.CASCADE, related_name="urls")
    url = models.TextField()
    unwrapped_url = models.TextField(blank=True)
    domain = models.CharField(max_length=255, db_index=True)
    registered_domain = models.CharField(max_length=255, blank=True, db_index=True)
    source = models.CharField(max_length=16, choices=Source.choices)
    anchor_text = models.TextField(blank=True)
    indicators = models.JSONField(default=list, blank=True)
    virustotal = models.JSONField(default=dict, blank=True)
    is_suspicious = models.BooleanField(default=False)

    class Meta:
        ordering = ["id"]


class Finding(models.Model):
    class Category(models.TextChoices):
        HEADER = "header", "Header anomaly"
        ROUTING = "routing", "Received chain"
        AUTH = "auth", "SPF / DKIM / DMARC"
        SPOOFING = "spoofing", "Spoofing indicator"
        URL = "url", "URL"
        DOMAIN = "domain", "Suspicious domain"
        ATTACHMENT = "attachment", "Attachment"
        YARA = "yara", "YARA match"
        VIRUSTOTAL = "virustotal", "VirusTotal"
        CONTENT = "content", "Message content"

    email = models.ForeignKey(EmailSample, on_delete=models.CASCADE, related_name="findings")
    category = models.CharField(max_length=16, choices=Category.choices, db_index=True)
    severity = models.CharField(max_length=8, choices=Severity.choices)
    title = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    evidence = models.JSONField(default=dict, blank=True)
    score = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["-score", "id"]

    def __str__(self):
        return f"[{self.severity}] {self.title}"


class SignInToken(models.Model):
    """A bearer token issued by /api/auth/login/ for the web frontend.

    One per sign-in (not one per user, like DRF's Token), so people sharing the demo account
    do not sign each other out. Only the SHA-256 of the key is stored; tokens expire.
    """

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="signin_tokens")
    key_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)

    def __str__(self):
        return f"sign-in for {self.user} until {self.expires_at:%Y-%m-%d %H:%M}"
