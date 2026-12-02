# ForensicVault: final report

Proposal 45, Class 3, Group 13. Domain: digital forensics.

Team: _add member names and roles (A: backend/data/auth, B: security engine/evaluation, C: frontend/reporting)_

## 1. Problem and outcome

Digital evidence is only useful if a reviewer can show that the file in front of them is the one that was collected, and can name everyone who held it in between. ForensicVault is a local web application that takes evidence in, seals it with SHA-256, records every hand-off in a hash-chained custody log, keeps analysts' notes tamper-evident, and produces a report whose verdict is recomputed from storage every time it is exported.

All seven functional requirements are implemented and enforced on the server. The work is backed by 328 automated tests (all pass) and 11 live evaluation cases, which also all pass. Each claim below links to the test or result that supports it.

## 2. Requirements coverage

| Requirement | How it is met | Evidence |
| --- | --- | --- |
| FR-1 Case roles | Admin, analyst and viewer roles; per-case membership; deny-by-default router; one policy function decides every request and names its rule | `tests/test_authorization.py` (role matrix over every route); [RESULTS](evaluation/RESULTS.md) T3 |
| FR-2 Chunked upload | Metadata, layout and policy checked before any bytes; magic bytes checked on chunk 0; each chunk hashed on arrival; chunks immutable once recorded | `test_workflow.py` intake and repeat tests; RESULTS T-final |
| FR-3 SHA-256 manifest | On finalize every chunk is re-read and re-checked, the size matched, then a self-hashed manifest stored with the engine version | `test_hashing_and_manifest.py`, `test_intake_seals_with_manifest_and_intake_custody`; RESULTS T5 |
| FR-4 Custody transfer | Hash-linked events; only the holder can transfer; recipient must be an active analyst on the case; races resolved by row lock | `test_engine_rules.py`, `test_invalid_transfers_are_rejected_and_logged`, `test_racing_custody_transfers_leave_one_winner`; RESULTS T2, T4 |
| FR-5 Sealed notes | Append-only, hash-chained, readable only by analysts on the case; contents withheld from reports | `test_custody_and_notes.py`; RESULTS T3 (admin denied) |
| FR-6 Access audit | Every login, denial, intake, seal, verification, transfer, note, config change, report and export is a hash-chained entry with its rule; secrets redacted; full export | `test_audit_chain.py`, `test_audit_routes.py`, `test_audit_export_contains_whole_verified_chain`; RESULTS T6 |
| FR-7 Verification and PDF/JSON report | Three-way verification (file, chunks, manifest) naming the first difference; reports in JSON, HTML and PDF with verdict, findings, recommended action and a report hash | `test_report_flags_tampered_item_with_its_rule`, `test_pdf_report_is_a_pdf`; RESULTS T1, T6; [sample-report.pdf](evaluation/sample-report.pdf) |
| Dashboard: status, severity/confidence, evidence, recommended action, history, filters | Every rule maps to a fixed severity, confidence and recommended action; the evidence list is sorted worst first with status and severity filters and a "needs attention" count; every verify is kept in an append-only table and any two runs can be compared side by side | `test_assessment_and_history.py`, `test_verification_history_is_kept_in_order`; RESULTS T-history |
| Accessibility (plan week 4) | Skip link, visible focus, ARIA tabs, live regions, labelled inputs, symbols as well as colour, contrast fixes, reduced motion; `jsx-a11y` lint as errors | [ACCESSIBILITY.md](ACCESSIBILITY.md); `npm run lint` |

## 3. Design

The layered design, data model, data-flow diagram with trust boundaries, result schema and audit format are in [ARCHITECTURE.md](ARCHITECTURE.md). The decisions that mattered most:

**Security logic sits in a package that cannot import the web or database layers.** `backend/security_engine` is plain functions returning `CheckResult(ok, rule, reason)`. `test_engine_isolation.py` enforces the boundary. As a result, every rule has unit tests that need neither a server nor a database (`test_engine_rules.py`, `test_file_validation.py`, `test_policy.py`).

**Every decision carries a rule name.** Instead of "unsafe" or "denied", the UI, reports and audit log say `evidence.chunk_altered: Chunk 1 no longer matches its SHA-256 recorded at intake` or `custody.recipient_not_custodian`. This is what the proposal's "seeded adverse sample identifies the particular indicator" asks for (RESULTS T1, T2).

**Storage is never trusted.** Finalize, verify and every report re-read the chunk files. Before this was fixed, reports copied the hash from the database and called a tampered file authentic (see section 6).

**Three independent integrity records.** Each chunk's hash at arrival, the whole-file hash, and the manifest's own hash. Comparing all three is what lets the system say which chunk changed and whether the record itself was edited (`test_verify_detects_an_edited_manifest`).

**Separation of duties.** Administrators manage users, policy and the audit log but cannot upload, hold custody or read notes, so no single account can both act and erase the record of acting (`test_authorization.py`).

**Append-only at three levels.** The application never issues updates to history tables, the database role lacks the privilege, and triggers reject changes even from the owner (`db/check_schema.sql`, `test_app_role_cannot_rewrite_history`).

**Configuration is versioned evidence.** The admin-editable intake policy is an append-only table. Each intake records the version that decided it, which is what the proposal's "administrator changes one permitted rule … both the new result and configuration change are traceable" requires (RESULTS T-config).

Stack: FastAPI, PostgreSQL 17 (Docker or Supabase), `cryptography` for Argon2id, Next.js with TypeScript. PostgreSQL replaced the suggested SQLite because row locks and advisory locks were needed to make concurrent custody transfers safe (RESULTS T4).

## 4. Security

The threat model lists 17 threats, each mapped to a mitigation and a test: [THREAT_MODEL.md](THREAT_MODEL.md). The proposal's required controls:

| Control | Implementation | Evidence |
| --- | --- | --- |
| Least privilege | App DB role has only `SELECT`/`INSERT` on history tables; RLS on; Supabase API roles revoked | `test_app_role_really_is_limited` |
| Password hashing | Argon2id at OWASP minimum parameters; 12-character minimum | `test_credentials_and_limits.py` |
| Session expiry | 60-minute sessions, server-side revocation on logout, die when the account is disabled | `test_expired_session_is_rejected`, `test_session_dies_when_the_account_is_disabled` |
| Server-side authorisation | Every route declares a permission; router denies by default | `test_every_route_needs_a_session_unless_explicitly_public` |
| Rate limiting | 5 failed logins per username per 5 minutes → 429; per-user limits per minute on sensitive actions (exports, verifies, transfers, note seals, account and policy changes) → 429 with `Retry-After`, audited once per burst | `test_login_rate_limit_then_correct_password_still_blocked`, `test_rate_limits.py`; RESULTS T-rate |
| Protected secrets | No default secrets; weak `CSRF_SECRET` stops startup; session tokens stored hashed | `test_config.py`, `test_session_token_is_not_in_the_body_and_is_stored_hashed` |
| Safe errors | One error envelope, stable codes, no stack traces or submitted values | `test_errors.py`; RESULTS T-final |
| CSRF | `SameSite=Strict` cookie plus HMAC token on every non-GET | `test_every_state_changing_route_needs_csrf` |
| Input validation | Pydantic with `extra="forbid"`, filename rules, magic bytes, layout, size limits before parsing | `test_file_validation.py`, `test_errors.py` |
| Recovery instructions | [USER_GUIDE.md § Recovery](USER_GUIDE.md#recovery) | RESULTS T-final (restart) |

## 5. Evaluation

Full details: [TEST_PLAN.md](TEST_PLAN.md) and [evaluation/RESULTS.md](evaluation/RESULTS.md).

| Measure | Result |
| --- | --- |
| Automated tests | 328 / 328 pass (303 without a database, 25 more against PostgreSQL) |
| Mandatory evaluation cases T1–T6, T-final | 7 / 7 pass, plus T-config, T-history, T-rate and M-1 |
| Adverse samples detected with the correct rule | 9 / 9 (4 on-disk tampers, 5 hostile intakes) |
| False positives on clean samples | 0 / 40 verifications |
| Decision latency, verify, server side | 6.6 ms mean, 8.5 ms p95 (67–320 byte samples) |
| Decision latency, verify, HTTP round trip | 43 ms mean, 50 ms p95 |
| Open critical authorisation / injection / secret / file-handling defects | 0 |

The rule-based checks are deterministic, so coverage is the measure that matters: every tamper the runner tries on disk (bit flip, replacement, append, deletion), the manifest edit covered by `test_verify_detects_an_edited_manifest`, and every hostile intake (malformed body, extra field, path traversal, hidden characters, wrong signature) is caught with its specific rule, and nothing clean is flagged.

## 6. Defects found during evaluation

Writing the evaluation cases turned up real defects, all fixed with a regression test. The table is in [TEST_PLAN.md](TEST_PLAN.md#defects-found-and-fixed-while-writing-these-tests). The most serious were a stored XSS in the HTML report, a report that trusted the database instead of re-hashing storage, and a race that let two people transfer the same item at once.

## 7. Limitations and ethics

See [LIMITATIONS_AND_ETHICS.md](LIMITATIONS_AND_ETHICS.md). In short: chains are not anchored outside the database, so a superuser who rewrites a whole suffix consistently is not detected; nothing is digitally signed per user; evidence is not encrypted at rest; the rate limiters are per process. A `VERIFIED_AUTHENTIC` verdict says the bytes and records are unchanged, not that the evidence is true or lawfully obtained.

## 8. Future work

1. Anchor the audit head hash externally (RFC 3161 timestamp) after each export.
2. Per-user signing keys for custody events and reports.
3. Encrypt chunks at rest with a key held outside the database.
4. Move the rate limiters into PostgreSQL so it survives restarts and works across workers.
5. Password reset, account disabling and idle timeout in the UI.

## 9. Reproducing this report

```bash
docker compose up -d --wait
cd backend && source .venv/bin/activate
TEST_DATABASE_ADMIN_URL=postgresql://postgres:local_dev_only@127.0.0.1:5433/postgres pytest
cd .. && FV_EVAL_ADMIN_PASSWORD='…' python scripts/run_evaluations.py --launch --port 8010 --admin-user eval-admin
cd frontend && npm run lint && npm run build
```

The demonstration script is in [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
