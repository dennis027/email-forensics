import csv
import io

from django.db import transaction
from django.http import HttpResponse
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle

from . import reports
from .analysis import yara_scan
from .models import EmailSample
from .serializers import (AttachmentSerializer, EmailSampleDetailSerializer, EmailSampleListSerializer,
                          EmailSampleUploadSerializer, ExtractedURLSerializer, FindingSerializer)
from . import jobs
from .tasks import analyze_email


class EmailSampleViewSet(mixins.CreateModelMixin, mixins.ListModelMixin, mixins.RetrieveModelMixin,
                         mixins.UpdateModelMixin, mixins.DestroyModelMixin, viewsets.GenericViewSet):
    """Upload suspicious emails (.eml / .msg) and retrieve forensic analysis.

    Non-staff investigators see only their own samples.
    """
    parser_classes = [MultiPartParser, FormParser, JSONParser]
    throttle_scope = "uploads"

    def get_throttles(self):
        # Only starting analysis costs worker time: uploads and re-analysis.
        return [ScopedRateThrottle()] if self.action in ("create", "reanalyze") else []

    def get_queryset(self):
        qs = EmailSample.objects.select_related("uploaded_by")
        user = self.request.user
        if not user.is_staff:
            qs = qs.filter(uploaded_by=user)
        params = self.request.query_params
        for field in ("status", "verdict", "case_reference", "file_sha256"):
            if params.get(field):
                qs = qs.filter(**{field: params[field]})
        # Pivot from the Indicators page: emails that contain a given indicator.
        from django.db.models import Q

        if params.get("domain"):
            d = params["domain"].lower()
            qs = qs.filter(Q(urls__registered_domain=d) | Q(urls__domain=d)).distinct()
        if params.get("url"):
            qs = qs.filter(Q(urls__url=params["url"]) | Q(urls__unwrapped_url=params["url"])).distinct()
        if params.get("origin_ip"):
            qs = qs.filter(origin_ip=params["origin_ip"])
        if params.get("from_address"):
            qs = qs.filter(from_address=params["from_address"].lower())
        if params.get("attachment_sha256"):
            qs = qs.filter(attachments__sha256=params["attachment_sha256"].lower()).distinct()
        if params.get("search"):

            term = params["search"]
            qs = qs.filter(Q(subject__icontains=term) | Q(from_address__icontains=term) |
                           Q(original_filename__icontains=term))
        if self.action in ("retrieve", "report", "iocs"):
            qs = qs.prefetch_related("findings", "attachments", "urls")
        return qs

    def get_serializer_class(self):
        if self.action == "create":
            return EmailSampleUploadSerializer
        if self.action == "list":
            return EmailSampleListSerializer
        return EmailSampleDetailSerializer

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        sample = serializer.save()
        transaction.on_commit(lambda: jobs.enqueue(analyze_email, str(sample.id)))
        return Response(EmailSampleListSerializer(sample).data, status=status.HTTP_202_ACCEPTED)

    def update(self, request, *args, **kwargs):
        # Only investigator metadata is editable; evidence and results are immutable.
        sample = self.get_object()
        for field in ("notes", "case_reference"):
            if field in request.data:
                setattr(sample, field, request.data[field])
        sample.save(update_fields=["notes", "case_reference"])
        return Response(EmailSampleDetailSerializer(sample).data)

    @extend_schema(responses={200: dict})
    @action(detail=False, methods=["get"])
    def summary(self, request):
        """Counts by verdict and status over the samples the caller can see (honours ?search= etc.)."""
        from django.db.models import Count

        qs = self.get_queryset().order_by()
        by_verdict = dict(qs.values_list("verdict").annotate(n=Count("id")))
        by_status = dict(qs.values_list("status").annotate(n=Count("id")))
        return Response({"total": sum(by_status.values()), "by_verdict": by_verdict, "by_status": by_status})

    @action(detail=True, methods=["post"])
    def reanalyze(self, request, pk=None):
        """Re-run the full pipeline (e.g. after updating YARA rules)."""
        sample = self.get_object()
        if sample.status in (EmailSample.Status.ANALYZING, EmailSample.Status.ENRICHING):
            return Response({"detail": "Analysis already in progress."}, status=status.HTTP_409_CONFLICT)
        if not (sample.file and sample.file.storage.exists(sample.file.name)):
            return Response({"detail": "The evidence file is no longer on the server (the hosted demo has a "
                                       "temporary disk). Upload the email again to re-analyse it."},
                            status=status.HTTP_409_CONFLICT)
        sample.status = EmailSample.Status.QUEUED
        sample.save(update_fields=["status"])
        transaction.on_commit(lambda: jobs.enqueue(analyze_email, str(sample.id)))
        return Response({"id": str(sample.id), "status": sample.status}, status=status.HTTP_202_ACCEPTED)

    @action(detail=True, methods=["get"])
    def headers(self, request, pk=None):
        sample = self.get_object()
        return Response({"headers": sample.headers, "received_hops": sample.received_hops,
                         "origin_ip": sample.origin_ip, "authentication": sample.authentication})

    @action(detail=True, methods=["get"])
    def findings(self, request, pk=None):
        return Response(FindingSerializer(self.get_object().findings.all(), many=True).data)

    @action(detail=True, methods=["get"])
    def attachments(self, request, pk=None):
        return Response(AttachmentSerializer(self.get_object().attachments.all(), many=True).data)

    @action(detail=True, methods=["get"])
    def urls(self, request, pk=None):
        return Response(ExtractedURLSerializer(self.get_object().urls.all(), many=True).data)

    @extend_schema(parameters=[OpenApiParameter("output", enum=["json", "csv"], required=False)])
    @action(detail=True, methods=["get"])
    def iocs(self, request, pk=None):
        data = reports.iocs(self.get_object())
        if request.query_params.get("output") == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["type", "value", "context"])
            for kind in ("sender_address", "reply_to", "return_path", "origin_ip", "message_id"):
                if data[kind]:
                    writer.writerow([kind, data[kind], ""])
            writer.writerows(["url", u, ""] for u in data["urls"])
            writer.writerows(["domain", d, ""] for d in data["domains"])
            for a in data["attachments"]:
                writer.writerow(["sha256", a["sha256"], a["filename"]])
                writer.writerow(["md5", a["md5"], a["filename"]])
            resp = HttpResponse(buf.getvalue(), content_type="text/csv")
            resp["Content-Disposition"] = f'attachment; filename="iocs-{pk}.csv"'
            return resp
        return Response(data)

    @extend_schema(parameters=[OpenApiParameter("output", enum=["json", "html", "md"], required=False)])
    @action(detail=True, methods=["get"])
    def report(self, request, pk=None):
        """Phishing investigation report. ?output=json (default) | html | md"""
        sample = self.get_object()
        if sample.status != EmailSample.Status.COMPLETED:
            return Response({"detail": f"Analysis not complete (status: {sample.status})."},
                            status=status.HTTP_409_CONFLICT)
        report = reports.build_report(sample)
        output = request.query_params.get("output", "json")
        if output == "html":
            resp = HttpResponse(reports.render_html(report), content_type="text/html; charset=utf-8")
            resp["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
        elif output == "md":
            resp = HttpResponse(reports.render_markdown(report), content_type="text/markdown; charset=utf-8")
        else:
            return Response(report)
        if request.query_params.get("download"):
            ext = "html" if output == "html" else "md"
            resp["Content-Disposition"] = f'attachment; filename="phishing-report-{pk}.{ext}"'
        return resp


class YaraRulesViewSet(viewsets.ViewSet):
    """Status of the loaded YARA rule set."""

    def list(self, request):
        files = yara_scan._rule_files()
        rules = yara_scan.get_rules()
        return Response({"rule_files": [p.name for p in files], "compile_errors": yara_scan.compile_errors(),
                         "rule_count": sum(1 for _ in rules) if rules else 0})


