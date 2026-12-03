# IT & ICT Intelligence Agent

A self-hostable technology-news briefing service with an authenticated admin dashboard, feed-based collection, SQLite/PostgreSQL storage, optional OpenAI-assisted summaries, and scheduled email delivery. Built for a single application instance and configured for **Africa/Blantyre (CAT, UTC+2)**.

> This repository contains the working application and deployment scaffolding. It cannot send mail until you configure valid email credentials and deploy it to a continuously running host. Do not add API keys, OAuth refresh tokens, SMTP passwords, or `ADMIN_TOKEN` to source control.

## What is implemented

- FastAPI app with `/health`, an admin dashboard, and protected JSON API.
- Default RSS/Atom sources spanning international technology, cybersecurity, cloud, developer, AI, and African technology coverage. The administrator can add, pause, update (toggle active state), or remove feeds.
- Scheduled collection and briefing runs at **07:00, 12:00, 17:00 and 21:00** local time by default. Admins can change the four daily times in Settings; `DELIVERY_TIMES` sets the initial schedule for a fresh database. APScheduler's SQLAlchemy job store persists jobs in the configured database. Use one app instance; multi-replica scheduling requires a dedicated scheduler/leader.
- Article deduplication by canonical feed URL, lightweight keyword categorisation across 15 topics, and an optional OpenAI summary path. Feed summaries are excerpts, not independent fact-checks. Verification status is displayed rather than claiming unsupported verification.
- Responsive admin UI with article search/filter, source management, delivery history, service status, recipient preferences, analytics, and manual collect/send actions.
- HTML and plain-text email, Gmail API OAuth2 support or SMTP fallback, delivery logging, bounded retry for manual sends, structured logs, and a health check.
- SQLite by default; PostgreSQL supported through `DATABASE_URL`.

## Local run

Python 3.11+ recommended.

```bash
python -m venv .venv
. .venv/bin/activate                 # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env: set a random ADMIN_TOKEN and email credentials before sending.
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000`. Enter the `ADMIN_TOKEN` from `.env`. The SQLite database is created at `./data/intelligence.db`. `/health` does not require admin credentials; all `/api/*` administration endpoints require `Authorization: Bearer <ADMIN_TOKEN>`.

Generate a suitable token:

```bash
python -c "import secrets; print(secrets.token_urlsafe(36))"
```

## Email setup

**Gmail API (recommended):** create a Google Cloud OAuth client, enable Gmail API, authorize a sender account with the `gmail.send` scope, and provide `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, `GMAIL_REFRESH_TOKEN`, and `SENDER_EMAIL`. The application exchanges the refresh token server-side and never returns these values to the UI.

**SMTP alternative:** provide `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, and `SENDER_EMAIL`. For Gmail SMTP, use an app password with 2-Step Verification enabled; never use your regular Google password. The recipient defaults to `bdarlingtone@gmail.com` and can be changed in Settings.

The first scheduled send happens at the next scheduled clock time, not immediately on startup. Use **Collect now** and **Send briefing** to test after configuring email. Delivery attempts and errors are retained in the dashboard/database. The service logs errors; configure host-level log alerting for operational notifications.

## AI and research limits

Set `OPENAI_API_KEY` and `AI_MODEL` to enable AI-assisted summary generation. `AI_MAX_ENRICHMENTS_PER_RUN` caps API calls per collection run (30 by default); remaining items use the fallback. The fallback mode uses feed-provided descriptions and a transparent notice; it does not invent missing details. The current collector uses configured RSS/Atom feeds only. It does not crawl arbitrary pages or claim multi-source claim verification. Feed availability, feed contents, publisher licensing/terms, and source selection need ongoing review by the operator. Only add public, permitted feeds, respect each publisher's rules and rate limits, and link readers to the original reporting. This system is an intelligence aid, not a substitute for editorial or security review. Opportunities are not scraped from arbitrary pages; verify application links at the publisher before acting.

## Deployment (Render or similar)

1. Create a persistent web service from this repository and install from `requirements.txt`.
2. Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`.
3. Set environment variables from `.env.example`. Set a strong `ADMIN_TOKEN`, `TIMEZONE=Africa/Blantyre`, recipient, and email provider values.
4. Attach a persistent disk and set `DATA_DIR` to its mount path when using SQLite (for example `/var/data`). Alternatively attach PostgreSQL and set `DATABASE_URL` to its connection URL. Never scale this process to multiple replicas with the in-process scheduler enabled.
5. Enable HTTPS, configure service-level backups for database/disk, and monitor `/health` and host logs. Apply OS/runtime updates regularly.

For PostgreSQL use a SQLAlchemy URL such as `postgresql+psycopg://...`; install the matching driver (e.g. `psycopg[binary]`) in your deployment requirements if needed. SQLite and a persistent disk need no extra driver.

## API overview

- `GET /health` — database and scheduler health.
- `GET /api/auth` — validate admin bearer token.
- `GET /api/overview`, `/api/articles`, `/api/sources`, `/api/deliveries`, `/api/settings`, `/api/tasks` — protected dashboard data.
- `POST /api/collect` — collect feeds immediately.
- `POST /api/briefing` — send a manual briefing (`{"edition":"On-demand briefing"}`).
- `POST /api/sources`, `PATCH /api/sources/{id}`, `DELETE /api/sources/{id}` — manage feeds.
- `PUT /api/settings` — update recipient email. Timezone is deployment configuration; change `TIMEZONE` and restart to apply.

All management APIs require a bearer token. The browser stores it only in session storage for the current tab; clear it by signing out. Keep the dashboard behind HTTPS and do not share the token.

## Tests / checks

```bash
python -m compileall -q app
python -m unittest discover -s tests -v
```

## Environment variables

See [`.env.example`](.env.example) for the full documented configuration, including all requested variables: `DATABASE_URL`, `OPENAI_API_KEY`, `AI_MODEL`, Gmail OAuth credentials, sender and recipient, timezone, and SMTP fallback.
