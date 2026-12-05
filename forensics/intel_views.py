"""Cross-email views: cases, shared indicators and attachments over the emails the caller can see."""
from django.db.models import Case, Count, IntegerField, TextField, Max, Min, Q, Value, When
from django.db.models.functions import Coalesce, NullIf
from rest_framework import generics, serializers
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .models import Attachment, EmailSample, ExtractedURL, Verdict
from .serializers import AttachmentSerializer

VERDICT_RANK = ["pending", "clean", "suspicious", "phishing", "malicious"]
INDICATOR_TYPES = ("domain", "url", "ip", "sender", "hash")
MAX_ROWS = 500


def visible_emails(user):
    qs = EmailSample.objects.all()
    return qs if user.is_staff else qs.filter(uploaded_by=user)


def _rank(path):
    return Max(Case(*[When(**{path: v}, then=Value(i)) for i, v in enumerate(VERDICT_RANK)],
                    default=Value(0), output_field=IntegerField()))


@api_view(["GET"])
def cases(request):
    """Emails grouped by case reference ('' = not assigned to a case)."""
    rows = (visible_emails(request.user).values("case_reference")
            .annotate(total=Count("id"), max_risk=Max("risk_score"), worst=_rank("verdict"),
                      first_seen=Min("created_at"), last_activity=Max("created_at"),
                      **{f"n_{v}": Count("id", filter=Q(verdict=v)) for v in VERDICT_RANK},
                      in_progress=Count("id", filter=Q(status__in=["queued", "analyzing", "enriching"])))
            .order_by("-last_activity"))
    return Response({"results": [{
        "case_reference": r["case_reference"], "total": r["total"], "max_risk": r["max_risk"],
        "worst_verdict": VERDICT_RANK[r["worst"] or 0], "in_progress": r["in_progress"],
        "first_seen": r["first_seen"], "last_activity": r["last_activity"],
        "by_verdict": {v: r[f"n_{v}"] for v in VERDICT_RANK},
    } for r in rows]})


def _indicator_rows(kind, emails, search):
    if kind in ("domain", "url"):
        base = ExtractedURL.objects.filter(email__in=emails)
        txt = TextField()
        key = (Coalesce(NullIf("registered_domain", Value("")), "domain", output_field=txt) if kind == "domain"
               else Coalesce(NullIf("unwrapped_url", Value("")), "url", output_field=txt))
        qs = base.annotate(value=key).values("value").annotate(
            emails=Count("email", distinct=True), max_risk=Max("email__risk_score"), worst=_rank("email__verdict"),
            flagged=Count("id", filter=Q(is_suspicious=True)),
            first_seen=Min("email__created_at"), last_seen=Max("email__created_at"))
    elif kind == "hash":
        qs = Attachment.objects.filter(email__in=emails).annotate(value=Coalesce("sha256", Value(""), output_field=TextField())).values("value").annotate(
            emails=Count("email", distinct=True), max_risk=Max("email__risk_score"), worst=_rank("email__verdict"),
            flagged=Count("id", filter=Q(is_suspicious=True)), label=Max("filename"),
            first_seen=Min("email__created_at"), last_seen=Max("email__created_at"))
    else:
        field = "origin_ip" if kind == "ip" else "from_address"
        qs = emails.exclude(**{field: ""}).annotate(value=Coalesce(field, Value(""), output_field=TextField())).values("value").annotate(
            emails=Count("id"), max_risk=Max("risk_score"), worst=_rank("verdict"),
            flagged=Count("id", filter=Q(verdict__in=["phishing", "malicious"])),
            first_seen=Min("created_at"), last_seen=Max("created_at"))
    if search:
        qs = qs.filter(value__icontains=search)
    return qs.exclude(value="").order_by("-emails", "-max_risk", "value")


@api_view(["GET"])
def indicators(request):
    """Indicators across emails, with how many emails share each one.

    ?type=domain|url|ip|sender|hash (default domain), ?search=, ?shared=1 (seen in 2+ emails only).
    """
    kind = request.query_params.get("type", "domain")
    if kind not in INDICATOR_TYPES:
        return Response({"detail": f"type must be one of {', '.join(INDICATOR_TYPES)}"}, status=400)
    emails = visible_emails(request.user).filter(status=EmailSample.Status.COMPLETED)
    search = request.query_params.get("search", "").strip()
    rows = _indicator_rows(kind, emails, search)
    if request.query_params.get("shared") in ("1", "true"):
        rows = rows.filter(emails__gte=2)
    counts = {k: _indicator_rows(k, emails, "").count() for k in INDICATOR_TYPES}
    return Response({"type": kind, "counts": counts, "truncated": rows.count() > MAX_ROWS, "results": [{
        "value": r["value"], "emails": r["emails"], "max_risk": r["max_risk"], "flagged": r["flagged"],
        "worst_verdict": VERDICT_RANK[r["worst"] or 0], "label": r.get("label", ""),
        "first_seen": r["first_seen"], "last_seen": r["last_seen"],
    } for r in rows[:MAX_ROWS]]})


class AttachmentListSerializer(AttachmentSerializer):
    email_id = serializers.UUIDField(source="email.id")
    email_subject = serializers.CharField(source="email.subject")
    email_verdict = serializers.CharField(source="email.verdict")
    email_from = serializers.CharField(source="email.from_address")
    email_created_at = serializers.DateTimeField(source="email.created_at")

    class Meta(AttachmentSerializer.Meta):
        fields = AttachmentSerializer.Meta.fields + ["email_id", "email_subject", "email_verdict", "email_from",
                                                     "email_created_at"]


class AttachmentList(generics.ListAPIView):
    """Every attachment across the caller's emails. ?flagged=1 (suspicious or YARA hit), ?search= (name/hash)."""
    serializer_class = AttachmentListSerializer

    def get_queryset(self):
        qs = (Attachment.objects.filter(email__in=visible_emails(self.request.user))
              .select_related("email").order_by("-email__created_at", "filename"))
        p = self.request.query_params
        if p.get("flagged") in ("1", "true"):
            qs = qs.filter(Q(is_suspicious=True) | ~Q(yara_matches=[]))
        if p.get("search"):
            t = p["search"].strip().lower()
            qs = qs.filter(Q(filename__icontains=t) | Q(sha256=t) | Q(md5=t) | Q(sha1=t) | Q(detected_type__icontains=t))
        return qs


assert {v for v in VERDICT_RANK} == {c.value for c in Verdict}
