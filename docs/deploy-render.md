# Hosting: GitHub Pages + Render + Neon

The hosted demo has three free parts:

| Part | Where | What runs |
|---|---|---|
| Web interface | GitHub Pages: `https://dennis027.github.io/email-forensics/` | The Vue app in `frontend/`, built with `npm run build:ghpages` |
| API | Render: `https://email-forensics-vesk.onrender.com` | The Docker image, started by `deploy/render-start.sh` |
| Database | Neon (Postgres 16, aws us-east-2) | Users, samples, findings and sign-in tokens |

The Compose stack (Postgres, Redis, Celery) is unchanged and still the way to run this for real work.

## How hosted mode differs from Compose

- **No Celery or Redis.** With `INPROCESS_TASKS=true`, analysis runs on one background thread in the
  web process (`forensics/jobs.py`). gunicorn runs **one** worker so that queue has one owner. When the
  process starts (`config/wsgi.py`), any email left `queued`/`analyzing`/`enriching` is picked up again.
- **Bearer tokens.** The interface and the API are on different sites, so there are no cookies. `POST
  /api/auth/login/` returns a token that is valid for `SIGNIN_TOKEN_HOURS` (12). Only its SHA-256 is stored.
  Each sign-in gets its own token, so one visitor signing out of the shared demo account doesn't sign out
  the others. The app keeps the token in `sessionStorage`, and it is cleared when the tab closes.
- **CORS** allows only the origins in `CORS_ALLOWED_ORIGINS` and sends no credentials.
- **Temporary disk.** Render's free plan has no persistent disk. Analysis results stay in Neon, but the
  uploaded `.eml` file is lost when the service restarts or sleeps (after 15 minutes idle). The demo emails
  are restored from the image on every boot. For other emails, *Re-analyse* returns 409 and asks for a new
  upload, and an email that was still being analysed is marked failed with that explanation.
- **Cold starts.** The first request after a sleep takes about 30–60 s. The interface says so if the API
  doesn't answer.

## 1. Neon

1. Create a project at <https://console.neon.tech> in region **AWS US East 2 (Ohio)**. That is next to
   Render's Ohio region.
2. Copy the connection string for the **direct** host (turn *Connection pooling* off). Django holds
   connections open (`DB_CONN_MAX_AGE=60`), which works best without PgBouncer in transaction mode. It looks
   like this:
   `postgresql://neondb_owner:…@ep-xxxx.us-east-2.aws.neon.tech/neondb?sslmode=require`
3. Keep it secret: it goes into Render only. TLS is enforced on the Django side as well
   (`DATABASE_SSL_REQUIRE`, default on).

## 2. Render (Web Service)

1. Push this repository to GitHub as `dennis027/email-forensics`.
2. Go to Render → **New → Web Service**, connect the repository, and fill in:

   | Field | Value |
   |---|---|
   | Name | `email-forensics` (gives `email-forensics-vesk.onrender.com`) |
   | Language / Runtime | **Docker** |
   | Branch | `main` |
   | Region | **Ohio (US East)**, next to Neon |
   | Root Directory | *(empty)* |
   | Dockerfile Path | `./Dockerfile` |
   | Docker Build Context | `.` |
   | Docker Command | `/app/deploy/render-start.sh` (optional: the image runs it by itself on Render) |
   | Instance Type | Free |
   | Health Check Path (Advanced) | `/api/health/` |
   | Auto-Deploy (Advanced) | **Off** if you use the CI deploy hook below, otherwise On |

3. Add these **Environment Variables**:

   | Key | Value |
   |---|---|
   | `DATABASE_URL` | the Neon connection string |
   | `DJANGO_SECRET_KEY` | click **Generate** (or a long random string) |
   | `DJANGO_DEBUG` | `false` |
   | `DJANGO_ALLOWED_HOSTS` | `.onrender.com` |
   | `DJANGO_CSRF_TRUSTED_ORIGINS` | `https://dennis027.github.io` |
   | `CORS_ALLOWED_ORIGINS` | `https://dennis027.github.io,http://localhost:5173` |
   | `INPROCESS_TASKS` | `true` |
   | `TRUSTED_PROXY_COUNT` | `1` |
   | `ADMIN_USERNAME` | `admin` |
   | `ADMIN_PASSWORD` | a strong password of your own |
   | `DEMO_USERNAME` | `demo` |
   | `DEMO_PASSWORD` | `inspect-the-headers` (must match `frontend/.env.ghpages`) |
   | `ENABLE_DNS_LOOKUPS` | `true` or `false` (see the trade-offs below) |
   | `MAX_UPLOAD_BYTES` | `10485760` |
   | `VIRUSTOTAL_API_KEY` | optional |

   `INPROCESS_TASKS=true` is required: there is no Celery worker or Redis on Render. Without it, uploads
   stay *queued* forever.

4. Create the service. On boot it applies migrations to Neon, creates or updates the `admin` and `demo`
   accounts (`python manage.py hosted_boot`, which resets their passwords from the variables), and seeds the
   five demo emails in `demo/emails/` (case `DEMO-2026-001`). Those are then analysed in the background.
5. Check that `https://email-forensics-vesk.onrender.com/api/health/` returns `{"status":"ok"}`.
6. If Render gave the service a different hostname, change `VITE_API_BASE` in `frontend/.env.ghpages`.

`render.yaml` describes the same service as a Blueprint, if you ever prefer that route. A manually created
Web Service ignores it.

### Deploys from CI

To deploy only commits that passed CI, turn Auto-Deploy off and use the deploy hook:

1. Render → email-forensics → **Settings → Deploy Hook**: copy the URL.
2. GitHub → repository → **Settings → Environments → New environment** `production`, then add a secret
   `RENDER_DEPLOY_HOOK_URL` with that URL.
3. Every push to `main` that touches the API runs the backend tests and the image build, then calls the hook.
   Commits that change only the frontend or docs don't redeploy the API. Migrations run when the service
   boots.

## 3. GitHub Pages

1. GitHub → repository → **Settings → Pages → Source: GitHub Actions**.
2. Push to `main` (or run the *frontend → GitHub Pages* workflow by hand). The workflow builds with
   `frontend/.env.ghpages`:
   - `VITE_BASE=/email-forensics/`: the repository path on Pages;
   - `VITE_API_BASE`: the Render URL; the Content-Security-Policy `<meta>` tag allows API calls only there;
   - `VITE_DEMO_USERNAME` / `VITE_DEMO_PASSWORD`: shown on the sign-in page. Keep them equal to the values in
     `render.yaml`.
3. `404.html` is a copy of `index.html`, so links like `/email-forensics/emails/<id>` work when opened directly.

If you change the GitHub account or use a custom domain, update `CORS_ALLOWED_ORIGINS` and
`DJANGO_CSRF_TRUSTED_ORIGINS` in Render to match.

## Local check of the hosted configuration

```bash
# API in hosted mode (SQLite, no Redis), on :8000
export DJANGO_DEBUG=false DJANGO_SECRET_KEY=$(openssl rand -hex 32) DJANGO_ALLOWED_HOSTS=localhost \
       CORS_ALLOWED_ORIGINS=http://localhost:5173 INPROCESS_TASKS=true \
       DEMO_USERNAME=demo DEMO_PASSWORD=inspect-the-headers ADMIN_USERNAME=admin ADMIN_PASSWORD=change-me
python manage.py migrate && python manage.py hosted_boot && gunicorn config.wsgi --workers 1 --threads 4

# Interface on :5173, calling the API directly (as on Pages)
cd frontend && npm install && VITE_API_BASE=http://localhost:8000 npm run dev
```

## Security trade-offs of the hosted demo

- **The demo account is shared and public.** Anyone can read and delete the demo emails, and they come back
  on the next boot. Don't upload real mail to the public demo: other visitors signed in as `demo` will see it.
  For real use, set `DEMO_USERNAME` to empty (no demo account is created) and create named accounts with
  `python manage.py createsuperuser` in the Render shell.
- **Live DNS lookups are visible to the sender.** With `ENABLE_DNS_LOOKUPS=true`, the attacker's nameservers
  see a query from Render's network when an email is analysed. Set it to `false` if that matters.
- **One container.** The analysis of untrusted files (MIME parsing, YARA) runs in the same process that holds
  the database credentials. Compose has the same split, but there the worker can be moved to an isolated
  network.
- **Token in `sessionStorage`.** A script injected into the page could read it. The CSP (scripts from the
  site only, API calls to Render only), the 12-hour expiry and the fact that report HTML is shown only in a
  fully sandboxed `<iframe>` limit this. Indicators (URLs, domains, addresses) are always shown defanged and
  are never links.
- **Rate limits.** Sign-in is limited to 10 per minute per IP, and uploads plus re-analyses to 60 per hour
  per user (`LOGIN_THROTTLE_RATE`, `UPLOAD_THROTTLE_RATE`). Render puts one proxy in front of the API
  (`TRUSTED_PROXY_COUNT=1`), so the client IP comes from `X-Forwarded-For`.
