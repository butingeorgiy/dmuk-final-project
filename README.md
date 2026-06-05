# SecureShare

Self-hosted web application for securely sharing confidential **files** and **text
secrets** inside an organisation: invite-only access, mandatory two-factor
authentication, server-side encryption, expiring/one-time/password-protected share
links, and an immutable audit log.

**Module:** CSEC3100K — Cyber Security (final-year project)
**Student:** Georgiy Butin
**Student ID:** P2773337

> This README is written for the assessor. Every command below is copy-paste
> runnable and reflects the code as implemented. The whole stack starts with one
> command and the automated test suite runs in Docker.

---

## 1. Tech stack

Versions are taken from `requirements.txt`, `Dockerfile` and `docker-compose.yml`.

| Layer | Technology | Version |
|-------|-----------|---------|
| Language / runtime | Python (`python:3.12-slim`) | 3.12 |
| Web framework | FastAPI | 0.115.6 |
| ASGI server | Uvicorn (`uvicorn[standard]`) | 0.34.0 |
| Server-side templates | Jinja2 | 3.1.5 |
| ORM | SQLAlchemy | 2.0.36 |
| Database | PostgreSQL (`postgres:16-alpine`) | 16 |
| DB driver | psycopg2-binary | 2.9.10 |
| Validation / settings | pydantic / pydantic-settings / email-validator | 2.10.4 / 2.7.1 / 2.2.0 |
| Content encryption | cryptography (AES-256-GCM) | 44.0.0 |
| Password-based key derivation | argon2-cffi (Argon2id) | 23.1.0 |
| Password hashing | passlib + bcrypt | 1.7.4 / 4.0.1 |
| Session tokens | PyJWT (HS256) | 2.10.1 |
| 2FA | pyotp (TOTP) | 2.9.0 |
| QR generation | qrcode[pil] | 8.0 |
| File upload parsing | python-multipart | 0.0.20 |
| Tests | pytest / pytest-cov / httpx / freezegun | 8.3.4 / 6.0.0 / 0.28.1 / 1.5.1 |
| API docs | Swagger UI (built into FastAPI) | — |

---

## 2. Security model (brief)

- **Server-side encryption.** Each file/secret is encrypted with **AES-256-GCM**
  under its own random **data-encryption key (DEK)**. The DEK is wrapped by a single
  base64 **`MASTER_KEY`** and stored in the database; file ciphertext is written to
  disk under a random UUID and plaintext is never persisted (`app/core/crypto.py`,
  `app/core/storage.py`, `app/services/item_service.py`). A password-protected share
  link stores its **own** copy of the DEK, wrapped by a key derived from the link
  password with **Argon2id** (`app/services/share_service.py`).
- **Mandatory TOTP 2FA.** Login is two-step (password, then TOTP); sessions are JWTs
  in an httpOnly cookie (`app/services/auth_service.py`, `app/core/security.py`).
- **Immutable audit log.** Significant actions are recorded in `audit_log`. Its
  `user_id` column has no foreign key, so records survive user deletion and there are
  no endpoints that update or delete them (`app/audit.py`, `app/models.py`).

---

## 3. Prerequisites

- **Docker Engine** with the **Docker Compose v2 plugin** (`docker compose …`).
- No local Python, PostgreSQL or virtualenv is required — everything (including the
  test suite) runs inside the containers.
- Pinned runtime images used by the build: `python:3.12-slim`, `postgres:16-alpine`.

The application listens on **port 8000**; PostgreSQL is also exposed on **5432** for
inspection.

---

## 4. Installation & running

```bash
# 1. Obtain the project
git clone https://github.com/butingeorgiy/dmuk-final-project secureshare
cd secureshare
# (If supplied as an archive instead, unzip it and `cd` into the project folder.)

# 2. Create your local environment file (never commit .env)
cp .env.example .env
# Now edit .env — see section 5 (generate MASTER_KEY and JWT_SECRET, paste SMTP creds).

# 3. Build and start the whole stack (FastAPI app + PostgreSQL)
docker compose up --build
```

Once it is running:

| What | URL |
|------|-----|
| Web application | http://localhost:8000 |
| Interactive API docs (Swagger UI) | http://localhost:8000/api/docs |
| ReDoc | http://localhost:8000/api/redoc |
| OpenAPI schema | http://localhost:8000/api/openapi.json |
| Health check | http://localhost:8000/healthz |

To run it in the background use `docker compose up --build -d`; stop with
`docker compose down` (add `-v` to also delete the database and encrypted-file
volumes for a clean slate).

The database schema is created automatically on first startup (no manual migration
step) and a default `invite_ttl_hours = 8` setting is seeded.

---

## 5. Environment configuration

All variables below come from **`.env.example`**. No real secrets are committed to
the repository — `.env` is git-ignored, and `.env.example` ships with empty values.

| Variable | Description |
|----------|-------------|
| `MASTER_KEY` | Base64-encoded **32-byte** key used to wrap per-object DEKs. Must decode to exactly 32 bytes or the app raises an error. |
| `JWT_SECRET` | Secret used to sign session JWTs (HS256). |
| `DATABASE_URL` | PostgreSQL connection string (SQLAlchemy/psycopg2 format). Preset for the bundled DB; **the compose file overrides this for the app service**, so you normally do not need to change it. |
| `SMTP_HOST` | SMTP host (default `smtp.yandex.ru`). |
| `SMTP_PORT` | SMTP port (default `465`; the code uses implicit TLS on 465, STARTTLS otherwise). |
| `SMTP_USER` | Sender address / SMTP username (Yandex). |
| `SMTP_PASSWORD` | Yandex **App Password** (see section 6). |
| `APP_BASE_URL` | Base URL used to build invite/share links, no trailing slash (default `http://localhost:8000`). |

> Other tunables (`storage_dir`, `jwt_algorithm`, `session_cookie_name`,
> `session_ttl_hours`, `default_invite_ttl_hours`) have safe built-in defaults in
> `app/config.py` and do not need to be set in `.env`.

**Generate the cryptographic secrets** (byte lengths match what the code expects):

```bash
# MASTER_KEY — must decode to exactly 32 bytes
python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"

# JWT_SECRET
python -c "import os,base64;print(base64.b64encode(os.urandom(48)).decode())"
```

If you do not have Python on the host, generate them via Docker instead:

```bash
docker run --rm python:3.12-slim python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"
docker run --rm python:3.12-slim python -c "import os,base64;print(base64.b64encode(os.urandom(48)).decode())"
```

Paste each value into the matching line in `.env`.

---

## 6. SMTP credentials for testing

User activation relies on invite emails sent via Yandex SMTP. To make assessment as
smooth as possible, a temporary Yandex App Password is delivered to the assessor by
email, together with the repository link — separately from the source code, never
committed to this repository. It is provided solely for evaluation.

This is a deliberate, time-limited convenience for the assessor, not an accidental
credential leak. The value is a revocable App Password (not the main account
password), scoped only to SMTP, and it will be revoked immediately after this
project has been graded.

To use it: open your local .env and set SMTP_USER to the sender address and
SMTP_PASSWORD to the App Password, both provided in that email. Do not commit .env.

---

## 7. Creating the first administrator

There is **no self-registration** — the first administrator must be created from the
CLI before anyone can log in. With the stack running, in a second terminal:

```bash
docker compose exec app python -m app.cli create-admin
```

It prompts for:

```
Full name:
Email:
Password:
Confirm password:
```

Non-interactive equivalent (useful for scripted assessment):

```bash
docker compose exec app python -m app.cli create-admin \
  --full-name "Jane Doe" --email jane@example.com --password "ChangeMe123"
```

On success it creates an **active** admin (bcrypt password hash, `role = admin`) and
prints, in the terminal, the account's **TOTP secret**, its **`otpauth://` URI** and a
**scannable QR code**. You need a current 6-digit TOTP code to sign in, so enrol this
secret in a TOTP generator first. The email must be a real, non-reserved domain (it is
validated), e.g. `name@example.com`.

> **No smartphone is required.** An assessor without a phone can paste the printed
> `otpauth://` URI (or the secret) into any desktop or web-based TOTP generator to obtain
> valid 6-digit codes — no smartphone authenticator app is required. (Scanning the QR
> code with a phone app such as Google Authenticator also works.)

---

## 8. End-to-end demo walkthrough

Follow these steps to exercise every major feature. (All UI text is English.)

1. **Create the admin** — section 7. Enrol the printed TOTP secret in a TOTP generator
   (phone app, or a desktop/web generator using the `otpauth://` URI / secret).
2. **Log in** — open http://localhost:8000, go to **Sign in**, enter the admin email,
   password and the current 6-digit TOTP code. You land on the dashboard.
3. **Create a user** — open **Admin**, use **Create a user** (full name + email).
   The system generates a single-use invite and sends an activation email via Yandex
   SMTP to that address. The user appears as **Pending activation**.
4. **Open the invite** — from the invitee's mailbox, open the activation link
   (`/activate/<token>`). Invite links are single-use and expire (default 8 hours,
   configurable by the admin under **Admin → Settings**).
5. **Activate (single screen)** — on the activation page the user: (a) sets a password,
   (b) scans the displayed QR code to bind TOTP, and (c) enters the first 6-digit code.
   All three are required. On success the account becomes active and the invite token
   is invalidated.
6. **Log in as the user** — sign in with the new password + a TOTP code from the
   authenticator bound in step 5.
7. **Add content** — on the dashboard:
   - **Upload a file** (encrypted on the server; only ciphertext is stored on disk), or
   - **Create a text secret** (encrypted at rest in the database).
   Owners can **Download** their files and **Reveal** their secrets from the dashboard.
8. **Create a share link** — open **Share links**, pick an item and set:
   - an **expiry** date/time (required),
   - optionally **one-time** (becomes unavailable after the first view),
   - optionally a **password** (the recipient must enter it; it derives the decryption
     key via Argon2id).
   You get a link of the form `http://localhost:8000/s/<token>`.
9. **Open as a recipient** (no account needed) — open the share URL in a fresh/private
   window:
   - if a password is set, you are prompted for it;
   - a **text** secret is displayed inline;
   - a **file** is offered via a **Download** button.
   For a one-time link, viewing the text (or downloading the file) consumes it; further
   access returns a 404 "link unavailable" page. Expired or revoked links also 404.
10. **Verify the audit trail** — back in **Admin**, the audit log shows the login,
    user creation, activation, upload/secret creation, share creation and share access
    events. Records cannot be edited or deleted from the application.

You can inspect/try the same operations as JSON over the documented API at
http://localhost:8000/api/docs.

---

## 9. Running the tests

The suite runs in Docker against a dedicated PostgreSQL test database (created
automatically; SMTP and system time are mocked). With the database up (or it will be
started as a dependency):

```bash
docker compose run --rm app pytest
```

Test configuration lives in `pyproject.toml`. The default options
(`--cov=app --cov-report=term-missing --cov-report=html --cov-fail-under=90`) mean:

- a per-file **coverage report with missing lines** is printed to the terminal;
- the run **fails if statement coverage drops below 90%**;
- an HTML coverage report is written to `htmlcov/` inside the run.

Pre-generated, reproducible artifacts are committed under **`reports/`**:

- `reports/coverage.xml`, `reports/junit.xml` — machine-readable coverage & test results.

(The browsable HTML report under `htmlcov/` is regenerated locally on each test run.)

---

## 10. Project structure

```
.
├── docker-compose.yml          # app + PostgreSQL services, volumes, healthcheck
├── Dockerfile                  # python:3.12-slim image, installs requirements
├── requirements.txt            # pinned Python dependencies
├── pyproject.toml              # pytest + coverage configuration (90% gate)
├── .env.example                # template env file (empty secrets)
├── README.md
├── app/                        # application package
│   ├── main.py                 # FastAPI app: routers, startup, error handlers, /healthz
│   ├── config.py               # environment-backed settings (pydantic-settings)
│   ├── database.py             # engine, session factory, schema bootstrap + seeding
│   ├── models.py               # ORM models: users, invites, items, share_links, audit_log, settings
│   ├── schemas.py              # Pydantic request/response models for the JSON API
│   ├── deps.py                 # DB session, client IP, auth guards (API + web), cookies
│   ├── audit.py                # immutable audit-log writer (no update/delete)
│   ├── cli.py                  # `create-admin` command (python -m app.cli)
│   ├── templating.py           # Jinja2 environment
│   ├── core/                   # security primitives
│   │   ├── crypto.py           # AES-256-GCM, DEK wrap/unwrap (master key & Argon2id password)
│   │   ├── security.py         # bcrypt, JWT sessions, TOTP, token generation
│   │   ├── storage.py          # encrypted-file storage on disk (ciphertext only)
│   │   ├── email.py            # SMTP invite delivery (Yandex)
│   │   └── qr.py               # QR generation (data URI + terminal renderer)
│   ├── services/               # business logic
│   │   ├── auth_service.py     # two-step login (password + TOTP), logout, audit
│   │   ├── user_service.py     # create-with-invite, activation, deletion (cascade)
│   │   ├── invite_service.py   # invite token lifecycle
│   │   ├── item_service.py     # files & secrets: encrypt, decrypt, delete
│   │   ├── share_service.py    # share links: create, validity, recipient access
│   │   └── settings_service.py # configurable invite TTL
│   ├── routers/
│   │   ├── api/                # JSON API under /api/v1 (auth, items, shares, public, admin)
│   │   └── web/                # server-rendered Jinja pages (login, activate, dashboard, shares, recipient, admin)
│   ├── templates/              # Jinja2 HTML templates
│   └── static/                 # styles.css + confirmation-modal script
├── tests/                      # pytest suite (unit + integration), conftest fixtures
└── reports/                    # committed coverage + junit artifacts
```

---

## 11. Known limitations (deliberate, documented trade-offs)

- **Single master key, not full envelope encryption / HSM.** All DEKs are wrapped by
  one `MASTER_KEY` held in the environment; there is no per-tenant key hierarchy or
  hardware-backed key store.
- **No key rotation.** Rotating `MASTER_KEY` would require re-wrapping existing DEKs;
  no rotation tooling is provided.
- **Server-side, not end-to-end, encryption.** The server holds the master key and
  decrypts content in memory to serve it; this is not zero-knowledge / E2E encryption.
- **In-memory file handling.** Uploads and downloads are processed fully in memory
  (no streaming), so very large files are bounded by available RAM.
- **Stateless sessions, no server-side revocation list.** Logout clears the session
  cookie but does not maintain a token blacklist; a JWT remains valid until it expires
  (default 12 hours).
- **Schema bootstrap, no migration framework.** Tables are created with
  `create_all` on startup; there is no Alembic migration history.
- **No browser-based UI tests.** Selenium/Playwright UI automation is intentionally
  out of scope; the Jinja pages are instead covered by endpoint integration tests
  (status, rendering, key elements/messages).
