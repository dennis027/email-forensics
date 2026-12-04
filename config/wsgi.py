import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
application = get_wsgi_application()

# Hosted mode: tasks run in this process, so pick up work a restart interrupted.
from django.conf import settings  # noqa: E402

if settings.INPROCESS_TASKS:
    import logging  # noqa: E402

    from forensics import jobs  # noqa: E402

    try:
        jobs.recover()
    except Exception:  # a cold Neon compute must not stop the web server from starting
        logging.getLogger(__name__).exception("Could not re-queue unfinished analyses")
