# Architecture and data flow

ForensicVault takes evidence files in over HTTP, seals each one with a SHA-256 manifest, records every change of holder in a hash-chained custody log, and can later prove (or disprove) that nothing changed. This document covers the layers, the data model, the trust boundaries and the formats that results and audit events use.

## Layers

The proposal asks for five layers. Each maps to one folder, and the dependency direction only runs downwards.

| Layer | Folder | What it owns |
| --- | --- | --- |
| 1. Browser interface | `frontend/src` | Forms, client-side pre-checks for convenience only, display of results with their rule names |
| 2. API / service | `backend/app/api`, `backend/app/services`, `backend/app/core` | Sessions, CSRF, role checks, request validation, error contract, audit writes, PDF/HTML rendering |
| 3. Security engine | `backend/security_engine` | Hashing, manifests, chunk verification, custody and audit hash chains, role policy, upload policy, transfer rules, redaction, rate limiting, severity assessment, password hashing |
| 4. Repository | `backend/app/repositories`, `db/schema.sql` | All SQL, append-only tables, locks that serialise chain writes |
| 5. Test fixtures | `sample_data/`, `backend/tests`, `scripts/run_evaluations.py` | Safe sample files, in-memory repository, evaluation runner |

The security engine imports nothing from FastAPI, psycopg or `app`. `tests/test_engine_isolation.py` fails the build if that changes, so every decision can be unit-tested without a server or database. Security decisions never live only in the browser: the intake form checks file extensions for convenience, but the server checks them again against the administrator's current policy.

## Data-flow diagram and trust boundaries

```mermaid
flowchart LR
    subgraph TB1["Trust boundary 1: user's browser (untrusted)"]
        U[Analyst / Viewer / Admin]
    end

    subgraph TB2["Trust boundary 2: Next.js server (same origin proxy)"]
        N[Next.js rewrites /api/v1/*]
    end

    subgraph TB3["Trust boundary 3: FastAPI process"]
        MW[Middleware: request ID, body limits, security headers]
        AUTH[Session + CSRF check, role policy]
        R[Route handlers]
        SE[Security engine: hashing, manifests, chains, policy]
    end

    subgraph TB4["Trust boundary 4: PostgreSQL (forensicvault schema, RLS, append-only triggers)"]
        DB[(users, sessions, cases, evidence, chunks, manifests, custody_events, sealed_notes, policy_config, audit_log)]
    end

    subgraph TB5["Trust boundary 5: evidence storage on disk"]
        FS[(backend/evidence_storage/<storage_key>/<n>.chunk)]
    end

    U -- "1. login, JSON requests, chunk bytes (HTTPS in production)" --> N
    N -- "2. same request, cookie preserved" --> MW
    MW --> AUTH --> R
    R -- "3. validate / hash / decide" --> SE
    R -- "4. parameterised SQL as forensicvault_app" --> DB
    R -- "5. write chunk under server-generated key" --> FS
    FS -- "6. re-read on finalize, verify, report" --> R
    R -- "7. result with rule + reason, report, audit export" --> N --> U
```

What crosses each boundary, and what is checked there:

| Crossing | Data | Controls at the boundary |
| --- | --- | --- |
| Browser → Next.js | Credentials, JSON, raw chunk bytes | Same-origin only, so the session cookie can be `SameSite=Strict`; no CORS is configured on the API |
| Next.js → API | Same request | Body size limits (1 MB JSON, 8 MB chunk) before parsing; server-generated request ID; security headers on every response |
| API → handlers | Parsed request | Session cookie resolved to a live, unexpired session of an active user; CSRF token (HMAC of the session token) on every non-GET; role and case-membership check per route; Pydantic schemas with `extra="forbid"` |
| Handlers → engine | Validated values | Pure functions that return `CheckResult(ok, rule, reason)` |
| Handlers → database | Records | Parameterised queries only; app role has `INSERT`/`SELECT` on append-only tables and no `UPDATE`/`DELETE`/`TRUNCATE`; triggers reject changes even for the owner |
| Handlers → disk | Chunk bytes | File names are `<storage_key>/<index>.chunk` with a random 128-bit key; the client's filename is display-only and never touches the path |
| Disk → handlers | Stored bytes | Never trusted: every finalize, verify and report re-hashes them against the database record |

## Working sequence

The proposal's seven stages map to these calls. Each stage only accepts output from the one before it.

1. **Case roles (FR-1).** `POST /auth/login` creates a session. Every later route runs `require_permission` or `require_case_permission`, which asks `security_engine.policy.decide()` and logs denials as `access.denied`.
2. **Chunked upload (FR-2).** `POST /cases/{id}/evidence` checks name, extension, declared type, size and chunk layout against the current policy version. `PUT .../chunks/{n}` checks the magic bytes of chunk 0, hashes every chunk, and refuses to replace a chunk that was already recorded with different bytes.
3. **SHA-256 manifest (FR-3).** `POST .../finalize` re-reads every chunk from disk, compares each with the hash recorded on arrival, checks the total against the declared size, then seals the item, stores the manifest and writes custody event #1 in one transaction.
4. **Custody transfer (FR-4).** `POST .../custody` runs `validate_transfer()` (sealed, requester is the holder, recipient is an active analyst on the case, not a self-transfer) and appends a hash-linked event under a row lock.
5. **Sealed notes (FR-5).** `POST .../notes` appends a note whose seal hash covers its content hash and the previous note's seal.
6. **Access audit (FR-6).** Every step above writes a hash-chained audit entry. `GET /audit/verify` re-walks the chain; `GET /audit/export` downloads it.
7. **Verification and report (FR-7).** `POST .../verify` and `GET /cases/{id}/report?format=json|html|pdf` re-hash storage, re-walk both chains, and give a verdict with the specific failing rule. Each verify is saved in `verification_results`, so `GET …/verifications` can list every run and the dashboard can compare two of them.

## Data model

Defined in `db/schema.sql`. Tables in the `forensicvault` schema, so Supabase's auto-generated API cannot see them.

| Table | Mutable? | Purpose |
| --- | --- | --- |
| `users` | yes (login time, active flag) | Account role: `admin`, `analyst` or `viewer`; Argon2id password hash |
| `sessions` | revocation only | SHA-256 of the session token, expiry |
| `cases`, `case_members` | members can be added | Per-case role (`analyst` or `viewer`) |
| `evidence` | until sealed; afterwards only `current_custodian_id` | Declared metadata, status `uploading`/`sealed`/`rejected`, sealed hash, rejection rule and reason |
| `evidence_chunks` | append-only | Index, size and SHA-256 of each chunk as received |
| `evidence_manifests` | append-only | The manifest JSON, its own SHA-256 and the engine version |
| `custody_events` | append-only | Hash-chained events per item; unique `(evidence_id, sequence_no)` |
| `sealed_notes` | append-only | Hash-chained notes per item |
| `policy_config` | append-only | Numbered versions of the intake policy, who changed it and why |
| `verification_results` | append-only | One row per verify run: outcome, decisive rule, severity, confidence, recommended action, both hashes, every check, who ran it and when |
| `audit_log` | append-only | Hash-chained log of every security-relevant action |

## Result schema

Every check in the engine returns the same shape, so every decision in the UI, the reports and the audit log carries a stable rule name and a sentence a person can read.

```json
{ "ok": false, "rule": "evidence.chunk_altered", "reason": "Chunk 1 no longer matches its SHA-256 recorded at intake." }
```

A verification adds the evidence that led to it:

```json
{
  "ok": false,
  "rule": "evidence.chunk_altered",
  "reason": "Chunk 1 no longer matches its SHA-256 recorded at intake.",
  "recorded_sha256": "9088…b451",
  "calculated_sha256": "1f2c…77a0",
  "manifest_ok": true,
  "chunks_checked": 4,
  "checks": [
    { "ok": false, "rule": "evidence.hash_mismatch", "reason": "…" },
    { "ok": false, "rule": "evidence.chunk_altered", "reason": "…" },
    { "ok": true, "rule": "manifest.intact", "reason": "…" }
  ],
  "engine_version": "1.0.0",
  "duration_ms": 7.9,
  "id": "5d0e…",
  "verified_at": "2026-11-29T10:12:04.551Z",
  "verified_by_username": "analyst1",
  "severity": "critical",
  "confidence": "certain",
  "recommended_action": "Treat this stored copy as compromised: do not use it or export it as evidence. Isolate the storage, re-acquire the item from its original source, and review the audit log for who had access."
}
```

### Severity, confidence and recommended action

`security_engine/assessment.py` maps every rule name to one fixed assessment, so the same result always gets the same severity and advice, and a reviewer can look the rule up to see why. Rules the table doesn't know get `medium` severity, `low` confidence and advice to read the reason and the audit log.

| Severity | Used for |
| --- | --- |
| `critical` | Stored bytes no longer match the seal: `evidence.hash_mismatch`, `evidence.chunk_altered`, `evidence.chunk_resized`, `evidence.chunk_missing`, `chunks.*` failures |
| `high` | A sealed record or chain was edited: `manifest.*`, `custody.chain_broken`, `custody.event_altered`, `note.*` failures |
| `medium` | Content doesn't match its declared type: `file.signature_mismatch`, `file.type_mismatch`, `file.binary_as_text` |
| `low` | Refused by policy or a malformed upload: `file.type_not_allowed`, `file.too_large`, `file.empty`, `file.name_*`, `upload.*`, `evidence.size_mismatch` |
| `none` | Passed, or not verified yet |

Confidence is `certain` for hash comparisons and policy rules, `high` for content checks such as magic bytes (a crafted file could get past them) and `low` for unknown rules.

Each evidence item in `GET /cases/{id}/evidence` carries its current `assessment` (from the latest verification for sealed items, the rejection rule for rejected ones) and a `last_verification` summary. Reports add `severity` and `recommended_action` to every finding.

Rule names in use:

| Area | Rules |
| --- | --- |
| Intake | `file.name_length`, `file.name_path`, `file.name_characters`, `file.type_not_allowed`, `file.type_mismatch`, `file.empty`, `file.too_large`, `file.signature_mismatch`, `file.binary_as_text`, `upload.chunk_too_large`, `upload.chunk_count_mismatch`, `evidence.chunk_immutable`, `evidence.size_mismatch` |
| Verification | `evidence.hash_intact`, `evidence.hash_mismatch`, `chunks.intact`, `evidence.chunk_altered`, `evidence.chunk_resized`, `evidence.chunk_missing`, `chunks.count_changed`, `manifest.intact`, `manifest.tampered`, `manifest.missing`, `manifest.hash_disagrees` |
| Custody | `custody.transfer_allowed`, `custody.not_sealed`, `custody.not_custodian`, `custody.self_transfer`, `custody.recipient_unavailable`, `custody.recipient_not_custodian`, `custody.concurrent_change`, `custody.chain_intact`, `custody.chain_broken`, `custody.event_altered` |
| Access | `policy.allow.role_grant`, `policy.deny.role_lacks_permission`, `policy.deny.no_role`, `policy.deny.unknown_role`, `auth.csrf_token_invalid`, `auth.bad_password`, `auth.unknown_user`, `auth.rate_limited`, `rate_limit.exceeded` |
| Configuration | `config.valid`, `config.size_out_of_range`, `config.no_types`, `config.unknown_type`, `config.duplicate_type` |

## Audit-event format

```json
{
  "sequence_no": 412,
  "occurred_at": "2026-11-23T22:38:10.048059Z",
  "actor_user_id": "6f1c…",
  "actor_role": "analyst",
  "action": "custody.transfer",
  "outcome": "denied",
  "target_type": "evidence",
  "target_id": "b2d0…",
  "request_id": "c41e…",
  "source_ip": "127.0.0.1",
  "rule": "custody.recipient_not_custodian",
  "policy_version": null,
  "details": { "to_user_id": "…" },
  "previous_hash": "a3f1…",
  "entry_hash": "77be…"
}
```

`entry_hash` is SHA-256 over the canonical JSON (sorted keys, no whitespace, UTF-8) of every field above except `sequence_no`, `previous_hash` and `entry_hash`, plus `previous_hash`. Changing, deleting or reordering any entry breaks every link after it. `details` passes through `security_engine.redaction` first, which replaces any key that looks like a password, token, secret, cookie or session with `[REDACTED]`.

## API

All under `/api/v1`. Everything except `/health*` and `POST /auth/login` needs a session.

| Method and path | Permission |
| --- | --- |
| `POST /auth/login`, `POST /auth/logout`, `GET /auth/me` | none / session |
| `GET /cases`, `POST /cases`, `GET /cases/{id}` | `case:read` / `case:create` |
| `POST /cases/{id}/members` | `case:manage_members` (admin only) |
| `GET, POST /cases/{id}/evidence` | `evidence:read` / `evidence:upload` |
| `PUT /cases/{id}/evidence/{eid}/chunks/{n}`, `POST …/finalize` | `evidence:upload` |
| `GET …/manifest` | `evidence:read` |
| `POST …/verify` | `evidence:verify` |
| `GET …/verifications?limit=50` (newest first, 1–200) | `evidence:read` |
| `GET, POST …/custody` | `custody:read` / `custody:transfer` |
| `GET, POST …/notes` | `note:read` / `note:seal` |
| `GET /cases/{id}/report?format=json\|html\|pdf` | `report:export` |
| `GET, POST /admin/users` | `user:manage` |
| `GET, PUT /admin/config`, `GET /admin/config/history` | `config:manage` |
| `GET /audit/events`, `GET /audit/verify`, `GET /audit/export` | `audit:read` |

Error codes are listed in the [README](../README.md#errors).

## Rate limits on sensitive actions

Besides the login limiter, `ActionRateLimiter` in `security_engine/rate_limit.py` gives each user a sliding one-minute budget per sensitive action. The check runs after the role check, so a denied request gets 403 and doesn't use up the budget.

| Action | Per user per minute |
| --- | --- |
| `evidence.chunk` | 1200 |
| `evidence.verify` | 120 |
| `evidence.intake`, `evidence.finalize`, `case.member_add` | 60 |
| `custody.transfer`, `note.seal`, `report.export`, `case.create` | 30 |
| `audit.verify`, `user.create`, `config.change` | 20 |
| `audit.export` | 10 |

Over the limit, the API answers `429 RATE_LIMITED` with `Retry-After`. The first refusal of a burst is audited as `rate_limit.exceeded` (details: `limited_action`, `limit`, `window_seconds`, `route`); later refusals in the same burst aren't, so a script can't flood the audit chain. Limits can be changed with `ACTION_RATE_LIMITS` (JSON, only known actions, each at least 1) or turned off with `ACTION_RATE_LIMITS_ENABLED=false`.

## Concurrency

Three races were found and closed, and each has a test against real Postgres in `tests/test_postgres.py` plus a live check in evaluation case T4:

- **Two transfers by the same holder.** The holder check now runs under `SELECT … FOR UPDATE` on the evidence row inside the write transaction. The loser gets `409 CONFLICT` and a `custody.concurrent_change` audit entry.
- **Two finalize calls.** The seal is an `UPDATE … WHERE status = 'uploading' RETURNING id`; the second call finds no row and gets 409. Seal, manifest and intake custody event share one transaction.
- **The same chunk re-sent with different bytes.** Bytes are written to a temporary file, the hash is recorded with `ON CONFLICT DO NOTHING`, and the file is only moved into place if the recorded hash is ours. A matching re-send returns `replayed: true`.

Audit, custody and note chains each take a Postgres advisory lock before reading the tail, so concurrent writers cannot fork a chain.
