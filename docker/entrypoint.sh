#!/bin/sh
set -e
# On Render (which sets RENDER=true) the image's default command starts hosted mode:
# migrate, seed the accounts/demo, one gunicorn worker on $PORT. An explicit Docker Command
# in the Render dashboard (anything other than the default gunicorn) is still honoured.
if [ "${RENDER:-}" = "true" ] && [ "$1" = "gunicorn" ]; then
    exec /app/deploy/render-start.sh
fi
if [ "${RUN_MIGRATIONS:-0}" = "1" ]; then
    python manage.py migrate --noinput
fi
exec "$@"
