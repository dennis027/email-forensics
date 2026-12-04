import hashlib

from django.conf import settings
from rest_framework import serializers

from .models import Attachment, EmailSample, ExtractedURL, Finding
from .parsers.msg import OLE_MAGIC

ALLOWED_EXTENSIONS = (".eml", ".msg")


class FindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = Finding
        fields = ["id", "category", "severity", "title", "description", "evidence", "score"]


class AttachmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Attachment
        fields = ["id", "filename", "content_type", "detected_type", "size", "md5", "sha1", "sha256",
                  "yara_matches", "virustotal", "is_suspicious"]


class ExtractedURLSerializer(serializers.ModelSerializer):
    class Meta:
        model = ExtractedURL
        fields = ["id", "url", "unwrapped_url", "domain", "registered_domain", "source", "anchor_text",
                  "indicators", "virustotal", "is_suspicious"]


class EmailSampleListSerializer(serializers.ModelSerializer):
    uploaded_by = serializers.StringRelatedField()

    class Meta:
        model = EmailSample
        fields = ["id", "case_reference", "original_filename", "file_type", "status", "verdict", "risk_score",
                  "subject", "from_address", "sent_date", "created_at", "analyzed_at", "uploaded_by"]


class EmailSampleDetailSerializer(EmailSampleListSerializer):
    findings = FindingSerializer(many=True, read_only=True)
    attachments = AttachmentSerializer(many=True, read_only=True)
    urls = ExtractedURLSerializer(many=True, read_only=True)

    class Meta(EmailSampleListSerializer.Meta):
        fields = EmailSampleListSerializer.Meta.fields + [
            "notes", "file_sha256", "file_size", "error", "from_display_name", "to_addresses", "cc_addresses",
            "reply_to", "return_path", "message_id", "origin_ip", "received_hops", "authentication",
            "virustotal_summary", "findings", "attachments", "urls"]


class EmailSampleUploadSerializer(serializers.ModelSerializer):
    file = serializers.FileField(write_only=True)

    class Meta:
        model = EmailSample
        fields = ["id", "file", "case_reference", "notes", "status"]
        read_only_fields = ["id", "status"]

    def validate_file(self, upload):
        name = upload.name or ""
        if not name.lower().endswith(ALLOWED_EXTENSIONS):
            raise serializers.ValidationError("Only .eml and .msg files are accepted.")
        if upload.size > settings.MAX_UPLOAD_BYTES:
            raise serializers.ValidationError(f"File exceeds {settings.MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.")
        if upload.size == 0:
            raise serializers.ValidationError("File is empty.")
        head = upload.read(8)
        upload.seek(0)
        if name.lower().endswith(".msg") and head != OLE_MAGIC:
            raise serializers.ValidationError("File has a .msg extension but is not an Outlook message.")
        return upload

    def create(self, validated_data):
        upload = validated_data.pop("file")
        digest = hashlib.sha256()
        for chunk in upload.chunks():
            digest.update(chunk)
        upload.seek(0)
        head = upload.read(8)
        upload.seek(0)
        sample = EmailSample(
            uploaded_by=self.context["request"].user,
            original_filename=upload.name[:255],
            file_type=EmailSample.FileType.MSG if head == OLE_MAGIC else EmailSample.FileType.EML,
            file_sha256=digest.hexdigest(),
            file_size=upload.size,
            **validated_data,
        )
        sample.file.save(sample.file_sha256, upload, save=False)
        sample.save()
        return sample
