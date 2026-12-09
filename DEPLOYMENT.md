# iApply Backend Deployment & Migration Guide

## Pre-Deploy Database Checklist

1. **Back up the PostgreSQL database before every release:**

   ```bash
   PGSSLMODE=verify-full pg_dump --format=custom --no-owner --no-acl -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" > "iapply_predeploy_$(date -u +%Y%m%dT%H%M%SZ).dump"
   ```

2. **Audit existing `User.email` rows (run against a staging copy or maintenance snapshot first):**

   ```bash
   python manage.py check_email_normalization
   ```

   This command prints only aggregate row counts (`total_users`, `mixed_case_or_untrimmed_users`, `case_insensitive_duplicate_groups`, `users_in_duplicate_groups`) and exits non-zero if any case-insensitive duplicate emails exist. Resolve duplicate accounts manually before running migrations (otherwise `accounts/migrations/0009_lowercase_user_emails.py` will refuse to run and raise `RuntimeError`).

3. **Inspect the pending migration plan:**

   ```bash
   python manage.py showmigrations
   python manage.py migrate --plan
   ```

4. **Apply migrations (before or during coordinated rollout; verify compatibility):**

   ```bash
   python manage.py migrate --noinput
   python manage.py makemigrations --check --dry-run
   ```

## Recent Migration Safety Review

- `accounts/migrations/0008_user_google_sub.py`: Adds nullable `google_sub` column (`null=True`, `blank=True`) and a unique index (`models.UniqueConstraint` / `unique=True`). Safe on existing rows (populated rows stay `NULL`; PostgreSQL allows multiple `NULL` values in a `UNIQUE` column). Small metadata/lock footprint (`ALTER TABLE ... ADD COLUMN` in PostgreSQL is instantaneous when `NULL` with no rewrite).
- `accounts/migrations/0009_lowercase_user_emails.py`: Safe data migration that normalizes existing `User.email` values to lowercase. Detects case-insensitive duplicates across existing rows FIRST and raises `RuntimeError` rather than merging or deleting user records. Reverse migration is intentionally a no-op (`migrations.RunPython.noop`) because original mixed-case spelling is not retained.
- `accounts/migrations/0010_accountdeletionrequest.py`: Creates a new `accounts_accountdeletionrequest` table and composite `(user, -created_at)` index for Google-only OTP account deletion verification. Zero impact on existing tables (`accounts_user` only gets a foreign key target).
- `tracker/migrations/0004_alter_application_date_applied_and_more.py`: Metadata-only `AlterField` changing `Application.date_applied` default from `django.utils.timezone.now` to `tracker.models._today_date`. Generates no destructive table rewrite on existing data.
- `tracker/migrations/0005_reminder_tracker_rem_applica_5c37ed_idx.py`: Adds a non-unique B-tree index on `tracker_reminder(application_id, remind_at)`. Note: on large production PostgreSQL tables, standard `CREATE INDEX` briefly takes a `SHARE` lock (blocking writes during index build); schedule during low traffic or verify table size first.
- `accounts/migrations/0011_user_last_weekly_summary_at_user_weekly_summary.py`: Adds `weekly_summary` (boolean, default `False`, so nobody is opted in) and nullable `last_weekly_summary_at`. Additive only.
- `tracker/migrations/0006_application_apply_by_application_contact_email_and_more.py`: Adds `job_url`, `apply_by`, `interview_at`, `contact_name`, `contact_email` to applications; all blank or nullable. Additive only.
- `tracker/migrations/0007_date_initial_status_events.py`: Data migration. Moves each application's automatic first "applied" timeline entry to the start of its `date_applied` when it was stamped later (the old behaviour stamped the moment of data entry). Only moves an event earlier and never past the next event; touches nothing else. Reverse is a no-op. Runs one small query per application.

## Weekly summary email

`python manage.py send_weekly_summaries` emails users who turned on "Weekly email summary" in Settings
(off by default). It skips anyone who received one in the last six days, so running it daily is safe;
`--dry-run` only counts recipients.

Nothing runs it automatically yet. Render's free tier has no scheduler, and Render Cron Jobs are a paid
service. Until one is set up (Render Cron Job with the same environment variables, or any other scheduler
that can run the command against the production database), the setting is stored but no email is sent.

## PostgreSQL Staging / CI Verification (Required Before Production Go-Live)

This repository does not assume PostgreSQL is installed on a local developer workstation. Note that `config/settings.py` reads the discrete `DB_*` variables below (it does **not** parse `DATABASE_URL`, and `CONN_MAX_AGE` is fixed at `60`). Before deploying to production, run the full migration chain and test suite against the target PostgreSQL engine version:

```bash
export DEPLOYMENT_ENV=production
export SECRET_KEY="<64+ char random value>"
export DB_ENGINE=postgres
export DB_NAME="<db-name>"
export DB_USER="<db-user>"
export DB_PASSWORD="<db-password>"
export DB_HOST="<db-host>"
export DB_PORT="5432"
export DB_SSLMODE=verify-full
export REDIS_URL="rediss://:<password>@<redis-host>:6379/1"
export CORS_ALLOWED_ORIGINS="https://<your-frontend-origin>"
export CSRF_TRUSTED_ORIGINS="https://<your-api-origin>"
export ALLOWED_HOSTS="<your-api-host>"
export EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend"
export EMAIL_HOST="<smtp-host>"
export EMAIL_PORT="587"
export EMAIL_USE_TLS="True"
export EMAIL_HOST_USER="<smtp-user>"
export EMAIL_HOST_PASSWORD="<smtp-password>"
export DEFAULT_FROM_EMAIL="no-reply@<your-domain>"
export GOOGLE_CLIENT_ID="<your-google-oauth-client-id>"

python manage.py check --deploy --fail-level WARNING
python manage.py migrate --noinput
python manage.py test
```

## Rollback Procedure

1. **Application rollback:** Redeploy the previous container/release artifact only if database schema changes are backward-compatible.
2. **Schema rollback (backward reversal):** Reverse targeted unapplied/new migrations with explicit target numbers only when safe (e.g., `python manage.py migrate tracker 0004` to drop the `Reminder` index, or `python manage.py migrate accounts 0009` to drop `AccountDeletionRequest`).
   - **Important:** `accounts/migrations/0009_lowercase_user_emails.py` uses a no-op reverse function; rolling back past `0009` does not restore original uppercase email casing.
3. **Full data rollback (destructive schema/data recovery):** Restore from the pre-deploy `pg_dump` or managed PostgreSQL point-in-time recovery (PITR) snapshot taken in Step 1:

   ```bash
   PGSSLMODE=verify-full pg_restore --clean --if-exists --no-owner --no-acl -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" iapply_predeploy_<timestamp>.dump
   ```

## Running in Production (Gunicorn & Static Files)

`manage.py runserver` and `DEBUG=True` are **prohibited** in production. Serve the WSGI application with Gunicorn using the checked-in `gunicorn.conf.py`:

```bash
python manage.py collectstatic --noinput
gunicorn -c gunicorn.conf.py config.wsgi:application
```

- `gunicorn.conf.py` binds to `GUNICORN_BIND` (default `0.0.0.0:$PORT`, fallback port `8001`, the project's dev port), uses bounded `workers` (`WEB_CONCURRENCY`, 1–16) and `gthread` `threads` (`GUNICORN_THREADS`, 1–8), sets `timeout = 30`, `graceful_timeout = 30`, `keepalive = 5`, `max_requests = 1000` (`jitter = 100`), caps request header/line limits (`limit_request_line = 4094`, `limit_request_fields = 64`, `limit_request_field_size = 4096`), and writes access/error logs to stdout/stderr.
- Ensure your reverse proxy (e.g., nginx, platform router) enforces HTTPS redirect, forwards `X-Forwarded-For` / `X-Forwarded-Proto` matching `NUM_PROXIES` and `TRUST_PROXY_SSL_HEADER`, and serves `STATIC_ROOT` (`staticfiles/`) if Django Admin is enabled (or keep Django Admin restricted/disabled in production).

## Local development port

The dev API runs on **port 8001** (`python manage.py runserver 8001`); the frontend's default `VITE_API_BASE_URL` is `http://127.0.0.1:8001`.
It used to be 8000, which collides with other local projects. Production origins and settings are unchanged; the gunicorn fallback port (only used when neither `GUNICORN_BIND` nor `PORT` is set) is also 8001.

## Free launch on Render + Vercel

`render.yaml` is a Render Blueprint for the API and its database. It contains **no secrets**: every `sync: false` value is typed into the Render dashboard by the owner. The frontend side is in the frontend repo's `DEPLOYMENT.md` ("Free launch on Vercel").

### Limits of the free tier (read before launching)
- **The free Postgres database expires 30 days after creation** (14 more days to upgrade before deletion) and has **no backups**. It is fine to try the app; before real people rely on it, upgrade it or point `DB_*` at a database that does not expire.
- **The API sleeps when idle**; the first request after a quiet period can take about a minute. The frontend wakes it as soon as the page loads and keeps users signed in through the delay. An external monitor hitting `/healthz` every 5 minutes keeps it awake (free instance hours allow one always-on service).
- **Outbound SMTP on ports 25, 465 and 587 is blocked** on free web services, so mail uses **port 2525** with STARTTLS. Use an SMTP relay that supports 2525 (for example Brevo or SMTP2GO). If mail still does not arrive, check the relay's logs; the fallback is a paid instance or an HTTP-API mail provider.
- Production settings require a **TLS Redis URL** (`rediss://`). Render's internal Key Value URL is plain `redis://`, so use a provider that gives a `rediss://` URL (for example Upstash).
- 512 MB RAM: the Blueprint runs one Gunicorn worker with two threads because each Argon2 hash uses about 100 MB.

### Steps
1. **Generate two values locally** and keep them private:
   `python -c "import secrets; print(secrets.token_urlsafe(64))"` for `SECRET_KEY` (production requires at least 50 characters), and a random path such as `manage-<8 random letters>/` for `ADMIN_URL`.
2. **Redis:** create a free Redis database in a region near Frankfurt and copy its `rediss://...` connection URL.
3. **Email:** create an SMTP relay account, verify the sender address you will send from, and note the SMTP host, login and key.
4. **Render:** New > Blueprint > pick this repository (branch `main`). Fill in the prompts:

   | Variable | Value |
   |---|---|
   | `SECRET_KEY` | the value from step 1 |
   | `ADMIN_URL` | the path from step 1 |
   | `ALLOWED_HOSTS` | the API hostname only, e.g. `iapply-api.onrender.com` |
   | `CSRF_TRUSTED_ORIGINS` | `https://` + that hostname |
   | `CORS_ALLOWED_ORIGINS` | the exact Vercel origin, e.g. `https://iapply.vercel.app` (add after step 6 if not known yet) |
   | `REDIS_URL` | the `rediss://` URL |
   | `EMAIL_HOST`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `DEFAULT_FROM_EMAIL` | from step 3 |
   | `GOOGLE_CLIENT_ID` | leave empty unless you use Google sign-in |

5. When the service is live open `https://<api-host>/readyz`: it must return `{"status":"ready"}` (database and Redis reachable).
6. Deploy the frontend (frontend repo, "Free launch on Vercel"), then set `CORS_ALLOWED_ORIGINS` to its exact origin and let the API redeploy.
7. **Check per-user rate limiting works behind Render's proxy.** The API trusts one proxy hop (`NUM_PROXIES=1`). Send 11 wrong-password sign-ins from your own connection: the 11th must return 429. Then try one sign-in from a different network (for example your phone): it must **not** be 429. If it is, the proxy count is wrong; set `NUM_PROXIES` to match.
8. Keep `ADMIN_URL` secret and non-default, never commit `.env` files, and rotate `SECRET_KEY` only deliberately (it signs sessions and codes). Free instances have no shell, so no admin user can be created there; the admin site stays unused unless you upgrade.

