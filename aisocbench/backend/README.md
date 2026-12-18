# Investigation API

The FastAPI application owns session validation, tenant-scoped reads, evidence review, report rendering and the case event stream. SQLite runs with WAL, foreign keys and versioned migrations. The startup guard rejects unrelated or legacy database files. The worker mounts the same host-local volume as the API and claims work independently of browser sessions.

## Run locally

From this directory, install the frozen requirements in a Python 3.11+ virtual environment. Select a dedicated SOC_DB file, set SOC_SECURE_COOKIES=0 for a loopback HTTP exercise, and set SOC_PUBLIC_ORIGIN to the frontend origin. Run the following commands.

    python -m pip install -r requirements.txt
    python -m app.manage migrate
    python -m app.manage provision --tenant local --email admin@example.test --role tenant_admin
    python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log

Provision prompts privately for the initial password. Use SOC_INITIAL_PASSWORD for controlled noninteractive provisioning. Run the frontend proxy at the configured origin. Use HTTPS, SOC_SECURE_COOKIES=1 and separate tenant identities in deployed environments. Uvicorn routes may contain private IDs; keep default raw access logs disabled.

## Session and account controls

Sessions expire after eight hours with a 30-minute idle bound. Only token digests are persisted. Password changes, password resets and suspension revoke existing sessions. The authenticated session response provides the CSRF token for state-changing requests. Tenant scope is derived from the validated user. Tenant administrator and platform administer roles operate inside their signed-in tenant. The audit endpoint also allows the SOC manager role.

Invitation and password reset mail requires SOC_MAIL_FROM, SOC_SMTP_HOST and an HTTPS SOC_PUBLIC_ORIGIN. The default implicit-TLS port is 465. Configure SOC_SMTP_USER and SOC_SMTP_PASSWORD_FILE when SMTP authentication is required. The emailed fragment contains a one-use, 20-minute secret. Account creation through an invitation succeeds after redemption. A delivery error invalidates the link. Verification of real mail delivery requires a configured relay.

## Validate

    python -m pip install "pytest==8.4.2" "httpx==0.29.0"
    python -m pytest -q
    docker build -t soc-workbench-api .

The container runs as UID 1000, binds internal port 8000 and checks /api/health. Mount writable local storage at /data. The app publishes its HTTP schema at /openapi.json. The case event stream sends an initial update, then updates keyed by committed event sequence. Each refresh rechecks session validity. Browser closure leaves all durable worker activity on the origin.

