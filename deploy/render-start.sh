#!/bin/sh
# Render web service entrypoint. One container runs the API and the analysis thread
# (INPROCESS_TASKS): there is no Celery worker or Redis on the free plan.
# Uploaded .eml files live on the container's temporary disk; the demo emails are
# restored from the image on every boot.
set -e
export MEDIA_ROOT="${MEDIA_ROOT:-/tmp/email-forensics/media}"
mkdir -p "$MEDIA_ROOT"

python manage.py migrate --noinput
# Admin + demo accounts (passwords reset from the environment) and the demo emails.
# Their analysis runs on the server's thread once gunicorn has started (config/wsgi.py).
python manage.py hosted_boot

# ONE worker process: the analysis queue lives in it. Threads serve concurrent requests.
exec gunicorn config.wsgi:application --bind "0.0.0.0:${PORT:-10000}" \
     --workers 1 --threads 4 --timeout 120 --forwarded-allow-ips "*" --access-logfile -
