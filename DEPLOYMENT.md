# GameZone deployment notes

- API contract: `GET /api/openapi.json`
- Health: `GET /api/health`
- Public games: `GET /api/games`
- Public channels: `GET /api/channels`
- SEO endpoints: `/robots.txt` and `/sitemap.xml` are generated from `PUBLIC_BASE_URL`.
- Google verification: set `GOOGLE_SITE_VERIFICATION` to the content value from Search Console's HTML-tag method.

Browser write requests require the session cookie plus `X-CSRFToken`. Machine API keys are deliberately read-only and are passed in `X-API-Key`. They cannot access administration or perform writes.

## Before public deployment

1. Install dependencies from `requirements.txt` and run `python -m unittest discover -s tests -v`.
2. Set unique secret values in the host's private environment settings. Never commit `.env`.
3. Set `APP_ENV=production`, `COOKIE_SECURE=1`, a stable `SECRET_KEY` (32+ characters), `OWNER_SETUP_CODE` (12+ characters), and 32+ character Admin/Support invitation codes.
4. Set `PUBLIC_BASE_URL` to the final HTTPS URL.
5. Configure a real SMTP provider before setting `REQUIRE_EMAIL_VERIFICATION=1`. Without SMTP, disable mandatory email verification and understand that email verification/password recovery cannot deliver messages.
6. Use durable storage for both the database and uploaded archives. This app currently uses SQLite and local private files; do not deploy it on an ephemeral filesystem and expect user data/uploads to persist.
7. Payment integration must remain disabled until a real merchant account and end-to-end callback tests are configured.
8. Add malware scanning and operational monitoring before accepting public uploads.

## Free hosting warning

Free hosting is suitable only for a limited preview. Render Free services sleep after 15 minutes without traffic, lose local files (including SQLite databases and uploads) on sleep/redeploy/restart, and its Free Postgres database expires after 30 days. Do not use Render Free with the current local SQLite/file-storage design for a live community site. Check the host's current limits before choosing it.

The current package is a backend-backed beta, not a fully production-hardened public service. Full email delivery, durable external database/object storage, malware scanning, complete translations, real payments, and end-to-end hosted tests are not included.
