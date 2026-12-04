# Email Forensics & Phishing Investigation Platform

A Django REST Framework service where investigators upload suspicious emails (`.eml` / `.msg`) and get an
explainable forensic analysis: Received-chain tracing, SPF/DKIM/DMARC validation, spoofing indicators, URL and
attachment extraction, hashing, YARA scanning, VirusTotal reputation, and a downloadable investigation report.

## Architecture

```
          POST /api/emails/ (multipart)                       ┌──────────────┐
client ───────────────────────────────▶ Django/DRF (web) ────▶│  PostgreSQL  │
          202 Accepted {id, status}          │                └──────────────┘
                                             │ analyze_email.delay(id)       ▲
                                             ▼                               │
                                          Redis ──▶ Celery worker ───────────┘
                                                    1. parse (.eml stdlib / .msg extract-msg)
                                                    2. headers + Received chain
                                                    3. SPF / DKIM / DMARC (+ live DNS checks)
                                                    4. spoofing indicators
                                                    5. attachments: hashes, triage, YARA
                                                    6. URLs: extract, unwrap, score domains
                                                    7. score + verdict
                                                    └─▶ enrich_virustotal (rate-limited) → rescore → completed
```

Status moves `queued → analyzing → enriching → completed` (or `failed`, with the error recorded).
The original file and every attachment are stored content-addressed by SHA-256 (no extension) on a volume
shared by web and worker.

## Quick start (Docker)

```bash
cp .env.example .env            # set DJANGO_SECRET_KEY, POSTGRES_PASSWORD, optionally VIRUSTOTAL_API_KEY
docker compose up -d --build
docker compose exec web python manage.py createsuperuser
```

API docs (Swagger UI): http://localhost:8000/api/docs/ · Admin: http://localhost:8000/admin/

```bash
TOKEN=$(curl -s -X POST localhost:8000/api/auth/token/ -d username=analyst -d password=... | jq -r .token)

# Upload
curl -H "Authorization: Token $TOKEN" -F file=@suspicious.eml -F case_reference=IR-2026-042 \
     localhost:8000/api/emails/

# Poll, then fetch results
curl -H "Authorization: Token $TOKEN" localhost:8000/api/emails/<id>/
curl -H "Authorization: Token $TOKEN" "localhost:8000/api/emails/<id>/report/?output=html&download=1" -o report.html
```

## Local development (no Docker)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python manage.py migrate
CELERY_TASK_ALWAYS_EAGER=1 .venv/bin/python manage.py runserver   # tasks run inline, no Redis needed
.venv/bin/python manage.py test forensics                          # 37 tests, offline
```

SQLite is used unless `POSTGRES_HOST` is set.

## Web interface

`frontend/` is a Vue 3 + Vite app for the API: a dashboard, the email list with verdict filters, and a detail
page with tabs for findings, authentication, the Received chain, links, attachments, raw headers, IOCs and the
report. Upload with drag and drop. Links and addresses are shown defanged, and the HTML report is
previewed in a sandboxed frame.

```bash
cd frontend && npm install && npm run dev      # http://localhost:5173, proxies /api to localhost:8000
```

Sign in with any Django user. `POST /api/auth/login/` returns a bearer token (12 h). The long-lived DRF
token from `/api/auth/token/` still works for scripts.

## Hosted demo (GitHub Pages + Render + Neon)

The interface is published to GitHub Pages and the API runs as one free Render web service backed by Neon
Postgres. There is no Redis or Celery there: analysis runs on a background thread in the web process
(`INPROCESS_TASKS=true`). Files: `deploy/render-start.sh` (`render.yaml` for the Blueprint route), `.github/workflows/{ci,pages}.yml`,
`frontend/.env.ghpages`. Step-by-step setup and the security trade-offs: [docs/deploy-render.md](docs/deploy-render.md).

## API

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/auth/token/` | Obtain API token |
| POST | `/api/auth/login/`, `/api/auth/logout/`; GET `/api/auth/me/` | Per-sign-in bearer token (web interface) |
| GET | `/api/health/` | Liveness + database check (public) |
| GET | `/api/emails/summary/` | Counts by verdict and status |
| POST | `/api/emails/` | Upload `.eml`/`.msg` (`file`, optional `case_reference`, `notes`) → 202 |
| GET | `/api/emails/` | List; filter `?status=` `?verdict=` `?case_reference=` `?file_sha256=` `?search=` |
| GET | `/api/emails/{id}/` | Full analysis: envelope, hops, auth, findings, attachments, URLs |
| PATCH | `/api/emails/{id}/` | Update `notes` / `case_reference` (evidence and results are immutable) |
| GET | `/api/emails/{id}/headers/` | Raw headers in wire order, parsed Received hops, auth summary |
| GET | `/api/emails/{id}/findings/` · `attachments/` · `urls/` | Sub-resources |
| GET | `/api/emails/{id}/iocs/?output=json\|csv` | IOC export (sender, origin IP, URLs, domains, hashes) |
| GET | `/api/emails/{id}/report/?output=json\|html\|md[&download=1]` | Investigation report |
| POST | `/api/emails/{id}/reanalyze/` | Re-run the pipeline (e.g. after adding YARA rules) |
| GET | `/api/yara/` | Loaded rule files, rule count, compile errors |

Non-staff users only see samples they uploaded; staff see everything.

## What gets analyzed

**Headers & routing** – Received headers are parsed into hops (from / by / with / id / for / timestamp), ordered
origin → destination, with per-hop delay. Parenthesised comments are masked during parsing so text like
`(using TLSv1.3 with cipher …)` doesn't corrupt clauses. The originating IP is the first public IP in the chain
(or `X-Originating-IP`). Flags: hops going back in time, future timestamps, long delays, missing/multiple From,
Date vs. first-hop drift, scripted mailers (PHPMailer, GoPhish, …).

**SPF / DKIM / DMARC** – Reported in three layers:
1. *Recorded*: only the **top-most** `Authentication-Results` is trusted (RFC 8601 §5); lower ones are listed as
   untrusted because a sender can forge them. `Received-SPF` is used as a fallback.
2. *Alignment*: DMARC relaxed alignment recomputed from From vs. SPF MAIL FROM and DKIM `d=`, using the Public
   Suffix List (so `mail.example.co.uk` aligns with `example.co.uk`).
3. *Live* (`ENABLE_DNS_LOOKUPS`): current DMARC policy (with org-domain fallback), SPF record, and DKIM
   re-verification with dkimpy. DNS failures are recorded as errors, never as "no record".

**Spoofing indicators** – email address in display name, brand in display name from an unrelated/free-mail domain,
lookalike sender domains (homoglyphs incl. Cyrillic/Greek, typosquats, brand+keyword, brand in subdomain),
cousin domains of the *recipient's* organisation (BEC), Reply-To diversion (worse if free-mail), Sender mismatch,
unaligned authenticated identities, spoofed major-brand domains with failing SPF, and urgency/credential-lure language.

**URLs** – from text and HTML bodies (`<a>`, forms, iframes, meta-refresh, scripts), HTML/SVG/PDF attachments
(including PDF `/URI` actions), and `List-Unsubscribe`. SafeLinks / Proofpoint / Google / Facebook wrappers are
unwrapped. Per-URL indicators: anchor-text/href mismatch, `user@host` tricks, raw IPs, punycode, lookalikes,
shorteners, free-hosting platforms (web.app, workers.dev, ipfs, …), abused TLDs, form actions, risky download
extensions, non-standard ports, `javascript:`/`data:` URIs. Findings are grouped per destination host.

**Attachments** – MD5/SHA-1/SHA-256, magic-byte type detection (PE, ELF, LNK, OLE, OOXML, PDF, RTF, ISO, OneNote,
HTML/SVG, archives), extension/content mismatch, double extensions, RTLO filenames, encrypted archives, risky
archive members, then YARA.

**YARA** (`yara_rules/`) – bundled rules for VBA auto-exec macros and suspicious calls, remote template injection,
RTF equation-editor exploits, PE files, LNK launchers, PowerShell cradles, JS/VBS/HTA droppers, OneNote payloads,
ISO images with executables, PDF auto-JavaScript/launch actions, HTML smuggling, credential-harvest forms,
Telegram exfiltration, obfuscated redirects and brand login pages. The HTML body is scanned too. Drop new `.yar`
files in the directory; workers recompile when any file's mtime changes, and a broken file is reported via
`/api/yara/` without disabling the others. Set `meta: severity = "critical|high|medium|low"` to control scoring.

**VirusTotal** – v3 **lookups only** (file hash, URL): nothing is uploaded, because submitted files become visible
to other VT customers and can tip off the attacker. Attachments are looked up first, then suspicious URLs, within
`VIRUSTOTAL_MAX_LOOKUPS` per email, spaced by `VIRUSTOTAL_MIN_INTERVAL` (15 s suits the public 4 req/min quota)
with 429 back-off. Enrichment is best-effort: a VT outage leaves local results intact.

## Scoring and verdicts

Each finding carries a score. The risk score sums them with diminishing returns (each successive finding counts
80 % of the previous), capped at 100, so many weak signals can't outweigh one strong one.

| Verdict | Rule |
|---|---|
| **Malicious** | a *critical* attachment, YARA or VirusTotal finding (confirmed malicious payload) |
| **Likely phishing** | score ≥ 45 |
| **Suspicious** | score ≥ 20 |
| **Likely clean** | otherwise |

Credential phishing without a payload tops out at *Likely phishing* however high the score; *Malicious* means
there is something to hunt for on endpoints.

## Reports

`/report/` returns JSON, Markdown or a standalone HTML page (light/dark, print-friendly) with: verdict and key
findings, envelope, authentication, Received chain, findings by category, attachments with hashes/YARA/VT, URLs,
IOCs, verdict-specific response recommendations, and analyst notes. All URLs and domains are **defanged**
(`hxxp://evil[.]com`) and never rendered as links; the HTML is served with `Content-Security-Policy: default-src 'none'`.

## Security notes

- Evidence is stored without file extensions and never served back by the API.
- `.msg` uploads must carry the OLE2 signature; file type is decided by content, not extension.
- Upload size is capped (`MAX_UPLOAD_BYTES`, default 25 MB).
- Containers run as a non-root user. Run the worker on an isolated network segment if you enable live DNS checks:
  DNS lookups of attacker domains are visible to the attacker's nameservers.

## Limitations

- `.msg` parsing is unit-tested against a stubbed extract-msg object; validate with real Outlook exports from
  your environment. Unsent drafts lack transport headers, so routing/auth analysis is limited for them.
- Live SPF *evaluation* against the origin IP isn't performed (only the record is fetched); the recorded result is
  authoritative.
- No sandbox detonation or URL crawling – static analysis and reputation only.
# email-forensics
