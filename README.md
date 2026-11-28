# ForensicVault

Evidence intake and chain-of-custody portal. It preserves hashes, custody events, access controls and an append-only audit trail.

## Status

| Area | State |
| --- | --- |
| FR-1 Case roles | Done on the server: policy engine, login, sessions, CSRF, role checks on every route |
| FR-6 Access audit | Done: hash-chained log, admin list and verify endpoints, dashboard view |
| Database schema | Done for users, sessions, cases, evidence, chunks, manifests, custody, audit |
| Security engine | Hashing, manifests, file validation, policy, audit chain, credentials, rate limiting |
| FR-2, FR-3, FR-4, FR-5, FR-7 | Not built. Routes exist with real role checks and return `501 NOT_IMPLEMENTED` |

Sealed notes (FR-5) still need a table in the schema.

## Layout

```
forensicvault/
├── frontend/               Next.js (TypeScript, Tailwind)
│   └── src/
│       ├── app/            login page and dashboard
│       ├── components/     audit log panel
│       └── lib/api.ts      API client
├── backend/
│   ├── app/                FastAPI service
│   │   ├── api/            routes, auth and role dependencies, deny-by-default router
│   │   ├── core/           settings, error contract, middleware
│   │   ├── repositories/   storage interface and PostgreSQL implementation
│   │   ├── services/       login and audit rules
│   │   ├── main.py         app factory
│   │   └── asgi.py         uvicorn entry point
│   ├── security_engine/    pure security logic, no web or database imports
│   ├── scripts/            create_user.py
│   └── tests/
├── db/
│   ├── schema.sql          PostgreSQL / Supabase schema
│   └── check_schema.sql    proves the append-only and validation rules hold
└── docker-compose.yml      optional local Postgres
```

## Setup (macOS)

You need Node 20+ and Python 3.11+, plus either Docker or a Supabase project.

### 1. Database

**Local with Docker.** This loads the schema automatically on first start:

```bash
docker compose up -d --wait
```

Give the API's role a password. Generate your own and use it in place of `YOUR_PASSWORD`:

```bash
openssl rand -hex 24
```

```bash
docker compose exec db psql -U postgres -d forensicvault -c "alter role forensicvault_app login password 'YOUR_PASSWORD'"
```

**Supabase instead.** In the SQL editor, run `db/schema.sql`, then:

```sql
alter role forensicvault_app login password 'YOUR_PASSWORD';
```

Tables live in the `forensicvault` schema rather than `public`, so Supabase's auto-generated REST API doesn't expose them. Don't add that schema to the API's exposed schemas.

### 2. Backend

```bash
cd backend
```

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

```bash
pip install -r requirements-dev.txt
```

```bash
cp .env.example .env
```

Edit `.env`: put your password in `DATABASE_URL`, and set `CSRF_SECRET` to the output of:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Create your first admin. It prompts for a password of at least 12 characters:

```bash
python -m scripts.create_user --username admin --role admin
```

Start the API. It listens on `127.0.0.1:8000`:

```bash
uvicorn app.asgi:app --reload
```

### 3. Frontend

In a second terminal:

```bash
cd frontend
```

```bash
npm install
```

```bash
npm run dev
```

Open http://localhost:3000 and sign in.

If port 8000 is taken, start uvicorn with `--port 8010` and add `API_ORIGIN=http://127.0.0.1:8010` to `frontend/.env.local`.

### Windows

The steps are the same, except for two commands. Activate the venv with `.venv\Scripts\activate`, and use `python` and `copy` in place of `python3` and `cp`.

## Tests

From `backend/` with the venv active:

```bash
pytest
```

The database tests skip unless they have a superuser URL. They create and drop their own throwaway database:

```bash
TEST_DATABASE_ADMIN_URL=postgresql://postgres:local_dev_only@127.0.0.1:5433/postgres pytest
```

To check the schema's rules directly, from the repo root:

```bash
docker compose exec -T db psql -U postgres -d forensicvault -v ON_ERROR_STOP=1 < db/check_schema.sql
```

## Roles

Admins run and review the system but can't handle evidence or read sealed notes, so no single account can both alter and audit a case.

| Permission | Admin | Analyst | Viewer |
| --- | --- | --- | --- |
| `user:manage`, `config:manage`, `audit:read` | ✓ | | |
| `case:create`, `report:export`, `evidence:verify` | ✓ | ✓ | |
| `case:read`, `evidence:read`, `custody:read` | ✓ | ✓ | ✓ |
| `evidence:upload`, `custody:transfer`, `note:read`, `note:seal` | | ✓ | |

Case permissions also require membership of that case, except for admins. A membership can't raise someone above their account role.

## Errors

Every error has the same shape, and the codes are stable. Stack traces only go to the server log, which `request_id` links back to.

```json
{ "error": { "code": "FORBIDDEN", "message": "You do not have access to this resource.", "request_id": "…" } }
```

| Code | Status | Meaning |
| --- | --- | --- |
| `AUTH_REQUIRED` | 401 | No valid session |
| `AUTH_INVALID_CREDENTIALS` | 401 | Wrong username or password |
| `FORBIDDEN` | 403 | Role check failed |
| `CSRF_FAILED` | 403 | Missing or wrong `X-CSRF-Token` |
| `NOT_FOUND` | 404 | No such route |
| `METHOD_NOT_ALLOWED` | 405 | Wrong method for the route |
| `CONFLICT` | 409 | A chunk was resent with different bytes, or custody changed hands mid-transfer |
| `PAYLOAD_TOO_LARGE` | 413 | Body over the limit |
| `VALIDATION_FAILED` | 422 | Bad input. Lists fields and error types, never the submitted values |
| `RATE_LIMITED` | 429 | Too many failed logins. See `Retry-After` |
| `BAD_REQUEST` | 400 | Other malformed request |
| `INTERNAL_ERROR` | 500 | Unexpected error |
| `NOT_IMPLEMENTED` | 501 | Feature not built yet |
| `SERVICE_UNAVAILABLE` | 503 | Database unreachable |

## Known limitations

- The login rate limiter is held in memory, so it resets on restart and isn't shared between worker processes. Behind the Next.js proxy every client has the same address, so it effectively limits per username.
- Sessions expire a fixed time after login, with no idle timeout.
- Audit rows and session rows are written separately, not in one transaction, so a crash between them could leave a session with no login event.
