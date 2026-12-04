FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --retries 10 --timeout 60 -r requirements.txt

COPY . .

# Evidence is never handled as root; media is a volume shared by web and worker.
RUN useradd --create-home --uid 1000 forensics \
    && mkdir -p /data/media /app/staticfiles \
    && chown -R forensics:forensics /data /app
USER forensics

ENV MEDIA_ROOT=/data/media
RUN DJANGO_SECRET_KEY=build python manage.py collectstatic --noinput -v0

EXPOSE 8000
ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["gunicorn", "config.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "3", "--timeout", "120"]
