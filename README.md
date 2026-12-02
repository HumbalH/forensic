# ForensicVault

Evidence intake and chain-of-custody portal. It preserves hashes, custody events, access controls and an append-only audit trail.

## Status

All seven functional requirements from Proposal 45 are built and enforced on the server. 371 automated tests pass, and all 11 cases in the live evaluation pass ([results](docs/evaluation/RESULTS.md)).

| Requirement | Where |
| --- | --- |
| FR-1 Case roles | `security_engine/policy.py`, `app/api/deps.py` |
| FR-2 Chunked upload | `app/api/routes/evidence.py`, `security_engine/file_validation.py` |
| FR-3 SHA-256 manifest | `security_engine/manifest.py` |
| FR-4 Custody transfer | `app/api/routes/custody.py`, `security_engine/custody.py` |
| FR-5 Sealed notes | `app/api/routes/notes.py`, `security_engine/notes.py` |
| FR-6 Access audit | `app/api/routes/audit.py`, `security_engine/audit_chain.py` |
| FR-7 Verification and PDF/JSON report | `app/api/routes/reports.py`, `app/services/pdf.py` |
| Severity, recommended action, history | `security_engine/assessment.py`, `verification_results` table |
| Rate limits on sensitive actions | `security_engine/rate_limit.py`, `app/api/deps.py` |
| Accessibility | [docs/ACCESSIBILITY.md](docs/ACCESSIBILITY.md) |

## Documents

| Document | Contents |
| --- | --- |
| [Final report](docs/FINAL_REPORT.md) | Requirements coverage, design decisions, results, every claim linked to evidence |
| [Architecture](docs/ARCHITECTURE.md) | Layers, data-flow diagram with trust boundaries, data model, result and audit formats, API |
| [Threat model](docs/THREAT_MODEL.md) | 17 threats mapped to mitigations and tests |
| [Test plan and results](docs/TEST_PLAN.md) | Test layers, evaluation cases, defects found and fixed |
| [Evaluation results](docs/evaluation/RESULTS.md) | Latest run of `scripts/run_evaluations.py` |
| [User and administrator guide](docs/USER_GUIDE.md) | Workflows per role, recovery, backups |
| [Limitations and ethics](docs/LIMITATIONS_AND_ETHICS.md) | Known gaps and the ethics statement |
| [Accessibility](docs/ACCESSIBILITY.md) | What the interface does for keyboard and screen-reader users, and the gaps |
| [Demo script](docs/DEMO_SCRIPT.md) | 13-minute walkthrough |

## Layout

```
forensicvault/
├── frontend/               Next.js (TypeScript, Tailwind)
│   └── src/
│       ├── app/            login page and dashboard
│       ├── components/     case, evidence, custody, notes, audit and admin panels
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
│   ├── migrations/         changes for databases created from an older schema.sql
│   └── check_schema.sql    proves the append-only and validation rules hold
├── docs/                   report, architecture, threat model, guides, evaluation results
├── sample_data/            safe synthetic evidence files
├── scripts/
│   └── run_evaluations.py  live evaluation runner (T1-T6, T-final)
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

If your database was created from an older `schema.sql`, apply the migrations once, in order. Each is safe to run again:

```bash
docker compose exec -T db psql -U postgres -d forensicvault -v ON_ERROR_STOP=1 < db/migrations/001_policy_config.sql
docker compose exec -T db psql -U postgres -d forensicvault -v ON_ERROR_STOP=1 < db/migrations/002_verification_results.sql
```

`002` adds the table that keeps every verification result for the history view.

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

To run the live evaluation (T1-T6, T-final, T-history, T-rate and measurements), see [docs/TEST_PLAN.md](docs/TEST_PLAN.md#running-it). It writes `docs/evaluation/RESULTS.md`.

To check the schema's rules directly, from the repo root:

```bash
docker compose exec -T db psql -U postgres -d forensicvault -v ON_ERROR_STOP=1 < db/check_schema.sql
```

## Roles

Admins run and review the system but can't handle evidence or read sealed notes, so no single account can both alter and audit a case.

| Permission | Admin | Analyst | Viewer |
| --- | --- | --- | --- |
| `user:manage`, `config:manage`, `audit:read`, `case:manage_members` | ✓ | | |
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
| `NOT_FOUND` | 404 | No such route or record |
| `CONFLICT` | 409 | Another request changed the record first, or a recorded chunk was sent with different bytes |
| `METHOD_NOT_ALLOWED` | 405 | Wrong method for the route |
| `PAYLOAD_TOO_LARGE` | 413 | Body over the limit |
| `VALIDATION_FAILED` | 422 | Bad input. Lists fields and error types, never the submitted values |
| `RATE_LIMITED` | 429 | Too many failed logins, or too many uses of a sensitive action in a minute. See `Retry-After` |
| `BAD_REQUEST` | 400 | Other malformed request |
| `INTERNAL_ERROR` | 500 | Unexpected error |
| `SERVICE_UNAVAILABLE` | 503 | Database unreachable |

## Known limitations

The full list is in [docs/LIMITATIONS_AND_ETHICS.md](docs/LIMITATIONS_AND_ETHICS.md). The ones most likely to matter day to day:

- The login and per-action rate limiters are held in memory, so they reset on restart and aren't shared between worker processes. Behind the Next.js proxy every client has the same address, so the login limit effectively applies per username. The action limits are per user anyway.
- Sessions expire a fixed time after login, with no idle timeout.
- Hash chains are not anchored outside the database, so a superuser who rewrites a whole chain consistently is not detected.
- Evidence files are stored unencrypted under `backend/evidence_storage`.
