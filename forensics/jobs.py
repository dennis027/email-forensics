"""Run analysis tasks either on Celery (Compose) or on a background thread (hosted).

Hosted mode (INPROCESS_TASKS=true) has no broker: tasks run one at a time on a single
thread in the web process, so VirusTotal's rate limit is respected and the DB sees one
writer. A restart loses the queue, so `recover()` re-queues unfinished work at startup.
"""
import logging
import threading
from concurrent.futures import ThreadPoolExecutor

from django.conf import settings
from django.db import close_old_connections

log = logging.getLogger(__name__)
_executor: ThreadPoolExecutor | None = None
_lock = threading.Lock()


def _pool() -> ThreadPoolExecutor:
    global _executor
    with _lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="analysis")
        return _executor


def _run(task, args):
    close_old_connections()
    try:
        task(*args)
    except Exception:
        log.exception("In-process task %s%r failed", getattr(task, "name", task), args)
    finally:
        close_old_connections()


def enqueue(task, *args):
    if settings.INPROCESS_TASKS:
        _pool().submit(_run, task, args)
    else:
        task.delay(*args)


def recover():
    """Hosted mode: re-queue samples whose analysis was cut short by a restart or sleep."""
    from .models import EmailSample
    from .tasks import analyze_email

    unfinished = EmailSample.objects.filter(status__in=[EmailSample.Status.QUEUED, EmailSample.Status.ANALYZING,
                                                        EmailSample.Status.ENRICHING])
    for sample in unfinished:
        if sample.file and sample.file.storage.exists(sample.file.name):
            EmailSample.objects.filter(pk=sample.pk).update(status=EmailSample.Status.QUEUED)
            enqueue(analyze_email, str(sample.pk))
        else:
            EmailSample.objects.filter(pk=sample.pk).update(
                status=EmailSample.Status.FAILED,
                error="The evidence file was lost when the server restarted (temporary disk). Upload it again.")
