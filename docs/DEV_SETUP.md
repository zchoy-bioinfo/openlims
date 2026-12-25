# OpenLIMS Development Setup (Phase 1)

This guide covers setting up OpenLIMS Phase 1 locally with PostgreSQL 16, Python 3.12+, Tailwind CSS CLI `v3.4.17`, and vendored frontend assets (no Node.js build chain required).

## Prerequisites

- Python `>=3.12`
- Docker and Docker Compose (for local PostgreSQL 16)
- `curl` (to download pinned Tailwind CSS CLI and vendored JS libraries)

## 1. Python Environment

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
```

## 2. Environment Variables

```bash
cp .env.example .env
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Edit `.env` to set `SECRET_KEY`, `OPENLIMS_ENCRYPTION_KEYS`, and (optionally) `DJANGO_SUPERUSER_EMAIL` / `DJANGO_SUPERUSER_PASSWORD`.

## 3. Start PostgreSQL 16

```bash
docker compose up -d db
docker compose ps
```

OpenLIMS requires PostgreSQL 16 (`SQLite` is explicitly rejected at startup).

## 4. Tailwind CSS & Vendored Frontend Assets

Download the pinned standalone Tailwind CSS CLI (`v3.4.17`) and build `static/css/tailwind.css`:

```bash
mkdir -p bin static/vendor static/css
curl -fsSL https://github.com/tailwindlabs/tailwindcss/releases/download/v3.4.17/tailwindcss-linux-x64 -o ./bin/tailwindcss
echo "7d24f7fa191d2193b78cd5f5a42a6093e14409521908529f42d80b11fde1f1d4  ./bin/tailwindcss" | sha256sum -c -
chmod +x ./bin/tailwindcss
./bin/tailwindcss -i static/css/input.css -o static/css/tailwind.css --minify
```

(On macOS Apple Silicon, replace `tailwindcss-linux-x64` with `tailwindcss-macos-arm64`, SHA-256 `a1d0c7985759accca0bf12e51ac1dcbf0f6cf2fffb62e6e0f62d091c477a10a3`.)

Download the pinned, CSP-safe vendored JavaScript assets and verify their SHA-256 checksums:

```bash
# HTMX v2.0.3
curl -fsSL https://unpkg.com/htmx.org@2.0.3/dist/htmx.min.js -o static/vendor/htmx.min.js
echo "491955cd1810747d7d7b9ccb936400afb760e06d25d53e4572b64b6563b2784e  static/vendor/htmx.min.js" | sha256sum -c -

# Alpine.js CSP build v3.14.8
curl -fsSL https://cdn.jsdelivr.net/npm/@alpinejs/csp@3.14.8/dist/cdn.min.js -o static/vendor/alpine-csp.min.js
echo "c98f46291087f0f93c9cdefb682d120fe1d2b3dcb649de83cfc1ad5b1fac58e4  static/vendor/alpine-csp.min.js" | sha256sum -c -
```

In GitHub Actions environments without direct local CDN egress, run the manual `sync-assets.yml` workflow (`.github/workflows/sync-assets.yml`) to rebuild `static/css/tailwind.css` and download both vendored JS files cleanly.

`pip install -e ".[dev]"` installs `psycopg[binary,pool]>=3.2`, so optional PostgreSQL connection pooling via `OPENLIMS_DB_POOL_MAX_SIZE` works without extra packages.

## 5. Bootstrap the Database

```bash
set -a
source .env
set +a
python manage.py bootstrap_db
```

`bootstrap_db` waits for PostgreSQL, acquires advisory lock `88421001`, runs migrations, creates `django_cache_table`, runs idempotent `seed_openlims`, and creates the initial email-only superuser when both `DJANGO_SUPERUSER_EMAIL` and `DJANGO_SUPERUSER_PASSWORD` are set.

## 6. Run the Development Server

`openlims/asgi.py` defaults to `openlims.settings.production`. Pass `DJANGO_SETTINGS_MODULE=openlims.settings.development` explicitly for local development (or keep it exported from `.env`):

```bash
DJANGO_SETTINGS_MODULE=openlims.settings.development uvicorn openlims.asgi:application --reload
```

For production-like static asset serving locally, run:

```bash
DJANGO_SETTINGS_MODULE=openlims.settings.build python manage.py collectstatic --noinput
```

## 7. Tests, Linting & Deployment Checks

```bash
ruff check .
pytest -v --tb=short
DJANGO_SETTINGS_MODULE=openlims.settings.production \
  SECRET_KEY="ci-deploy-check-secret-key-at-least-50-chars-long-0123456789" \
  OPENLIMS_ENCRYPTION_KEYS="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')" \
  DATABASE_URL="postgres://openlims:openlims@localhost:5432/openlims" \
  OPENLIMS_ALLOWED_HOSTS="lims.example.org" \
  OPENLIMS_CSRF_TRUSTED_ORIGINS="https://lims.example.org" \
  python manage.py check --deploy
```
