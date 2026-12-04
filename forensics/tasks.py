import logging

from celery import shared_task

from . import jobs
from .analysis import pipeline
from .models import EmailSample
from .parsers import EmailParseError

log = logging.getLogger(__name__)


def _set_status(sample_id, status, error=""):
    EmailSample.objects.filter(pk=sample_id).update(status=status, error=error)


@shared_task(bind=True, acks_late=True, max_retries=0)
def analyze_email(self, sample_id):
    """Offline analysis, then hand off to VirusTotal enrichment (slow due to API rate limits)."""
    sample = EmailSample.objects.get(pk=sample_id)
    _set_status(sample_id, EmailSample.Status.ANALYZING)
    try:
        pipeline.analyze_locally(sample)
    except EmailParseError as exc:
        _set_status(sample_id, EmailSample.Status.FAILED, f"Parse error: {exc}")
        return
    except Exception as exc:
        log.exception("Analysis of %s failed", sample_id)
        _set_status(sample_id, EmailSample.Status.FAILED, f"{type(exc).__name__}: {exc}"[:2000])
        raise
    _set_status(sample_id, EmailSample.Status.ENRICHING)
    jobs.enqueue(enrich_virustotal, str(sample_id))


@shared_task(bind=True, acks_late=True, max_retries=0)
def enrich_virustotal(self, sample_id):
    sample = EmailSample.objects.get(pk=sample_id)
    try:
        pipeline.enrich_with_virustotal(sample)
    except Exception as exc:
        # Enrichment is best-effort: keep the local results and record why VT is missing.
        log.exception("VirusTotal enrichment of %s failed", sample_id)
        sample.virustotal_summary = {"enabled": True, "errors": [f"{type(exc).__name__}: {exc}"[:500]]}
        sample.save(update_fields=["virustotal_summary"])
    pipeline.mark_completed(sample)
