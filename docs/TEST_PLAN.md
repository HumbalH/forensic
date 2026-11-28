# Test plan and results

Three layers of tests, from fastest to most realistic. The proposal's acceptance bar is 80% of automated tests passing with no open critical authorisation, injection, secret-exposure or unsafe-file-handling defects. Current state: 328 of 328 automated tests pass and 11 of 11 evaluation cases pass.

## 1. Unit and API tests (no database)

`cd backend && pytest` runs 303 tests in about 25 seconds against an in-memory repository (`tests/fakes.py`) that implements the same interface as the Postgres one.

| File | What it covers |
| --- | --- |
| `test_policy.py`, `test_authorization.py` | Role matrix over HTTP for every route and role, deny-by-default router, CSRF on every state change, non-member and missing case look identical |
| `test_auth.py`, `test_credentials_and_limits.py` | Login, session lifetime and revocation, disabled accounts, rate limiting, Argon2id, CSRF token binding |
| `test_errors.py`, `test_config.py` | Error envelope, no stack traces, validation errors never echo values, body limits, security headers, settings refuse weak secrets |
| `test_hashing_and_manifest.py`, `test_file_validation.py`, `test_engine_rules.py` | SHA-256, manifests, chunk verification, filename and signature checks, chunk layout, transfer rules, policy-change rules |
| `test_audit_chain.py`, `test_audit_routes.py`, `test_custody_and_notes.py` | Hash chains detect edits, deletions and reordering |
| `test_engine_isolation.py` | `security_engine` imports nothing from the web or database layers |
| `test_assessment_and_history.py` | Every failure rule has a fixed severity, confidence and action; tampered bytes are critical and certain; unknown rules are flagged, not passed; verify saves its result; history keeps every run for comparison; viewers can read it; reports carry severity and action |
| `test_rate_limits.py` | Per-user, per-action sliding window; 429 with `Retry-After`; one audit entry per burst; one user's burst doesn't block another; denied requests don't spend the budget; every limited action is wired to a route; overrides validated at startup; bounded memory |
| `test_workflow.py` | End-to-end through the API: intake, tamper detection, repeated and conflicting submissions, valid and invalid transfers, racing transfer, policy change traceability, report verdicts, HTML escaping, PDF, audit export |

## 2. Database tests (real PostgreSQL)

```bash
TEST_DATABASE_ADMIN_URL=postgresql://postgres:local_dev_only@127.0.0.1:5433/postgres pytest
```

Adds 25 tests that create a throwaway database from `db/schema.sql` and connect with the same limited role the API uses. They cover the grants, append-only triggers, injection strings stored as data, superuser tampering being caught, and real thread races: 8 concurrent audit writers, 6 concurrent finalizes, 6 concurrent custody transfers. They also check that verification history comes back in order and that the database refuses an unknown severity.

`db/check_schema.sql` checks the schema constraints and triggers directly in SQL.

## 3. Evaluation runner (live system)

`scripts/run_evaluations.py` drives the running API over HTTP, as the browser does. With `--launch` it starts the API itself, so it can also kill and restart it for the recovery test. It writes [evaluation/RESULTS.md](evaluation/RESULTS.md) and `results.json`, plus a sample report in PDF and JSON.

| Case | Input | Expected | Result |
| --- | --- | --- | --- |
| T1 Altered / replaced file | A sealed 4-chunk pcap, then: a flipped bit, the file replaced by `tampered_traffic.pcap`, 8 bytes appended, a chunk deleted | `ok=false` with the specific rule and chunk each time; passes again once restored | PASS |
| T2 Invalid transfer | Transfer to self, to a viewer, to an analyst outside the case, to a nonexistent user, by a non-holder, with a 1-character reason | 422/403 with a named rule, logged as denied, chain unchanged; one valid transfer then succeeds | PASS |
| T3 Unauthorised access | Viewer uploads and exports, admin reads notes, outsider reads case, analyst reads audit log or changes policy, no session | 401/403 with an identical generic message, each 403 logged as `access.denied` | PASS |
| T4 Concurrent actions | 8 simultaneous transfers of one item; 6 simultaneous finalizes of one upload | Exactly one success each, the rest 409/403, chains intact | PASS |
| T5 Hash verification | `network_traffic.pcap` sealed and verified | Server hash equals the runner's own SHA-256; three checks pass | PASS |
| T6 Audit export | `GET /audit/export`, then re-hash every entry in the runner without server code; JSON and PDF report | Both chain checks agree; every action of the run is present; no password appears; report hash recomputes | PASS |
| T-config | Admin removes `.pcap` from the policy, analyst submits a pcap, admin restores, analyst resubmits | Rejected with `file.type_not_allowed` citing the new policy version; accepted after restore; both changes audited | PASS |
| T-final | Malformed JSON, unexpected field, path traversal, RTL-override name, PNG declared as PDF, 9 MB chunk, 2 MB JSON, repeated chunk, conflicting chunk, double finalize, missing CSRF, wrong password, API restart | Stable error codes, nothing internal exposed, repeats idempotent or 409, sessions and chains survive restart | PASS |
| T-history | The T5 and T1 verifications of one item, read back from its history as analyst and viewer | Six runs newest first (clean, four tampers, clean), each tamper critical with an action; list shows the latest assessment | PASS |
| T-rate | analyst2 exports reports in a tight loop; then another analyst exports | 429 `RATE_LIMITED` with `Retry-After` after 30; still refused; one `rate_limit.exceeded` audit entry; other user unaffected | PASS |
| M-1 Measurement | 9 adverse inputs, 4 clean samples verified 10 times each | All adverse caught, no false positives | PASS: 9/9 detected, 0/40 false positives |

Latency from the last run: verification takes 6.6 ms on average on the server (p95 8.5 ms) and 43 ms as an HTTP round trip (p95 50 ms), for 67-byte to 320-byte samples on a Linux laptop with Postgres in Docker. Exact numbers vary per run and are written to `RESULTS.md` each time.

### Running it

Create an admin for the runner once (from `backend/`, venv active):

```bash
python -m scripts.create_user --username eval-admin --role admin
```

Then from the repo root:

```bash
FV_EVAL_ADMIN_PASSWORD='the password you chose' python scripts/run_evaluations.py --launch --port 8010 --admin-user eval-admin
```

The runner creates its own per-run accounts and case and leaves them in place for inspection. To keep a development database clean, point `DATABASE_URL` at a separate database for the run (see the [user guide](USER_GUIDE.md#running-the-evaluation)).

## Defects found and fixed while writing these tests

| Defect | Severity | Fix | Test |
| --- | --- | --- | --- |
| Filenames and case titles were placed into the HTML report unescaped (stored XSS) | Critical (injection) | `html.escape` on every value plus a script-free CSP | `test_html_report_escapes_stored_values` |
| Re-sending a chunk with different bytes overwrote the file on disk but kept the old hash | High (unsafe file handling) | Chunks are immutable once recorded | `test_a_recorded_chunk_cannot_be_replaced` |
| The holder check for a transfer ran outside the write lock, so two racing transfers could both succeed | High (authorisation) | Check under `SELECT … FOR UPDATE` | `test_racing_custody_transfers_leave_one_winner` |
| A second finalize raised a unique-constraint error and returned 500 | Medium | Conditional update, 409 | `test_racing_finalizes_seal_exactly_once` |
| Custody could be transferred to a viewer, a non-member or a disabled user | Medium (authorisation) | `validate_transfer` rules | `test_invalid_transfers_are_rejected_and_logged` |
| The dashboard decided "is current holder" by comparing the username to `analyst1` | Medium | Session now returns the user's ID | browser smoke test |
| Reports did not re-hash evidence, so a tampered file still showed as authentic | High | Reports run the same verification as `/verify` | `test_report_flags_tampered_item_with_its_rule` |
| `db/check_schema.sql` failed on any database with real rows because some `UPDATE`s had no `WHERE` | Low | Scoped to the test row | `check_schema.sql` passes |

No critical authorisation, injection, secret-exposure or unsafe-file-handling defect is open.
