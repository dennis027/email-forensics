from django.contrib import admin

from .models import Attachment, EmailSample, ExtractedURL, Finding


class FindingInline(admin.TabularInline):
    model = Finding
    extra = 0
    fields = ["severity", "category", "title", "score"]
    readonly_fields = fields


class AttachmentInline(admin.TabularInline):
    model = Attachment
    extra = 0
    fields = ["filename", "detected_type", "size", "sha256", "is_suspicious"]
    readonly_fields = fields


@admin.register(EmailSample)
class EmailSampleAdmin(admin.ModelAdmin):
    list_display = ["original_filename", "case_reference", "status", "verdict", "risk_score", "from_address",
                    "created_at"]
    list_filter = ["status", "verdict", "file_type"]
    search_fields = ["subject", "from_address", "case_reference", "file_sha256", "message_id"]
    readonly_fields = [f.name for f in EmailSample._meta.fields if f.name not in ("notes", "case_reference")]
    inlines = [FindingInline, AttachmentInline]


@admin.register(Attachment)
class AttachmentAdmin(admin.ModelAdmin):
    list_display = ["filename", "detected_type", "size", "sha256", "is_suspicious", "email"]
    search_fields = ["filename", "sha256", "md5", "sha1"]


@admin.register(ExtractedURL)
class ExtractedURLAdmin(admin.ModelAdmin):
    list_display = ["domain", "source", "is_suspicious", "email"]
    search_fields = ["url", "domain"]
    list_filter = ["is_suspicious", "source"]


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ["title", "severity", "category", "score", "email"]
    list_filter = ["severity", "category"]
