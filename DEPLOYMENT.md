# GameZone deployment notes

## Render Blueprint
The repository includes `render.yaml`. In Render, choose **New + → Blueprint**, connect this repository, and apply the Blueprint. It runs Flask through Waitress, checks `/api/health`, and mounts a persistent disk at `/var/data` for SQLite and uploaded media.

**Cost and persistence:** the Blueprint uses Render's paid Starter service and a 1 GB persistent disk. Render's free web service does not provide persistent local storage; SQLite databases and uploaded files must not be stored on an ephemeral filesystem for a live community site.

## First owner account
After the first deploy, open the service's Environment settings and copy the generated `OWNER_SETUP_CODE`. Use it once in the site's first-owner setup form. Choose your own strong password. Keep the Admin and Support invitation codes private.

## Production settings
- `APP_ENV=production`
- `SECRET_KEY`: unique generated secret, 32+ characters
- `OWNER_SETUP_CODE`: unique generated code, 12+ characters
- `ROLE_CODE_ADMIN` and `ROLE_CODE_SUPPORT`: unique generated secrets, 32+ characters
- `COOKIE_SECURE=1`
- `DATA_DIR=/var/data`
- `DATABASE_PATH=/var/data/gamezone.sqlite3`
- `REQUIRE_EMAIL_VERIFICATION=0` until a real SMTP provider is configured
- Set `PUBLIC_BASE_URL` to the final HTTPS URL after deployment.

Without SMTP, email verification and password-reset emails cannot be delivered. Do not enable mandatory email verification until SMTP credentials are configured.

## API and security
- API contract: `GET /api/openapi.json`
- Health: `GET /api/health`
- Public games: `GET /api/games`
- Public channels: `GET /api/channels`
- SEO endpoints: `/robots.txt` and `/sitemap.xml`
- Browser write requests require the session cookie and `X-CSRFToken`.
- Machine API keys are read-only and use `X-API-Key`.

The current app is a backend-backed beta, not a fully production-hardened public service. External database/object storage, malware scanning, operational monitoring, real payment end-to-end testing, SMTP delivery, and complete translations still require additional work. Keep payments disabled until a real merchant account and callback tests are configured.
