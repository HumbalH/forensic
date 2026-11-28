# Threat model

Scope: the ForensicVault web app, API, database and evidence store as run locally from this repository. Trust boundaries and data flows are drawn in [ARCHITECTURE.md](ARCHITECTURE.md#data-flow-diagram-and-trust-boundaries).

## Assets

| Asset | Why it matters |
| --- | --- |
| Evidence bytes and their sealed SHA-256 | The whole point of the system: a court or reviewer must be able to trust that the file is the one taken in |
| Custody chain | Shows who held each item and when; a gap or forged hand-off undermines admissibility |
| Sealed notes | Analysts' findings; may name suspects or victims, so readable only by analysts on the case |
| Audit log | The record a reviewer uses to reconstruct who did what |
| Credentials and sessions | Whoever holds them acts as that user |
| Intake policy | Decides what can be uploaded; a silent change could let disguised files in |

## Actors

| Actor | Capability assumed |
| --- | --- |
| Outsider | Can reach the web app, has no account |
| Viewer | Valid viewer account, member of some cases |
| Analyst on another case | Valid analyst account, not a member of the target case |
| Analyst on the case | Legitimate access, but may try to cover a mistake or act alone |
| Administrator | Manages users and policy; must not be able to alter evidence or read notes |
| Someone with disk access | Can edit files under `backend/evidence_storage` (stolen laptop, careless sysadmin, malware) |
| Someone with database superuser access | Can bypass grants and triggers |

## Threats and mitigations

Each row names the test that shows the mitigation works. `W:` is `backend/tests/test_workflow.py`, `P:` is `backend/tests/test_postgres.py`, `E:` is a case in [evaluation/RESULTS.md](evaluation/RESULTS.md).

| # | STRIDE | Threat | Mitigation | Evidence |
| --- | --- | --- | --- | --- |
| T-01 | Tampering | Someone with disk access edits, truncates, extends or deletes a stored chunk after it was sealed | Every verify and every report re-hashes each chunk from disk and compares it with the per-chunk hash recorded on arrival, the whole-file hash and the manifest's own hash. The first difference is named (`evidence.chunk_altered`, `…_resized`, `…_missing`) | W: `test_verify_names_the_altered_chunk`, `test_verify_detects_a_replaced_file`, `test_verify_detects_a_deleted_chunk`; E: T1 (4/4 tampers caught) |
| T-02 | Tampering | A database row (manifest, custody event, note, audit entry) is edited directly | App role has no `UPDATE`/`DELETE`/`TRUNCATE` on those tables; triggers reject changes even for the owner; each table is hash-chained, so a superuser edit is still caught on the next verify | `db/check_schema.sql`; P: `test_app_role_cannot_rewrite_history`, `test_verification_catches_tampering_by_a_superuser`; W: `test_verify_detects_an_edited_manifest` |
| T-03 | Tampering | A chunk is re-uploaded with different bytes after its hash was recorded, so the file on disk no longer matches the manifest | A recorded chunk can never be replaced: same bytes return `replayed: true`, different bytes return 409 and an `evidence.chunk_conflict` audit entry. Bytes are written to a temp file and only moved into place once the hash is recorded | W: `test_a_recorded_chunk_cannot_be_replaced`; P: `test_resent_chunk_keeps_the_first_hash`; E: T-final |
| T-04 | Spoofing | A file is disguised by its name (`report.pdf` that is really an executable, `photo‮gnp.exe`) | Extension must map to the declared media type; chunk 0 must start with that type's magic bytes; text must be valid UTF-8 with no NULs; names with path separators or Unicode control/format characters are refused | `tests/test_file_validation.py`; W: `test_wrong_signature_rejects_and_explains`; E: T-final |
| T-05 | Elevation of privilege | A viewer, an analyst on another case, or an admin performs an action their role does not allow | Deny-by-default router; every route declares its permission; `security_engine.policy` decides from the role on that case; admins cannot upload, transfer or read notes. All denials return the same generic 403 and are logged as `access.denied` | `tests/test_authorization.py` (every route × every role); W: `test_viewer_cannot_export_report`, `test_only_admins_change_policy`; E: T3 |
| T-06 | Information disclosure | An analyst probes case IDs to learn which cases exist | Non-members and nonexistent cases get an identical 403 body | `tests/test_authorization.py`; E: T3 ("identical denial for real vs missing case: True") |
| T-07 | Repudiation | A custodian denies handing evidence over, or a forged hand-off is inserted | Each custody event is hash-linked to the one before; only the current holder can transfer; recipient must be an active analyst on the case; every attempt, allowed or not, is in the audit log with its rule | W: `test_invalid_transfers_are_rejected_and_logged`, `test_only_the_current_custodian_can_transfer`; `tests/test_custody_and_notes.py`; E: T2 |
| T-08 | Tampering | Two simultaneous requests race (double transfer, double finalize), leaving a forked chain or an item held by two people | Row lock on the evidence row plus advisory locks on each chain; conditional seal update; the loser gets 409 | P: `test_racing_custody_transfers_leave_one_winner`, `test_racing_finalizes_seal_exactly_once`, `test_concurrent_writers_keep_the_chain_intact`; E: T4 |
| T-09 | Spoofing | Password guessing against the login form | Argon2id hashes (OWASP minimum parameters); 5 failures per username in 5 minutes triggers `429` with `Retry-After`; unknown users take the same time as wrong passwords | `tests/test_credentials_and_limits.py`, `tests/test_auth.py` |
| T-10 | Spoofing | Cross-site request forgery from another tab | Session cookie is `HttpOnly`, `SameSite=Strict`, `Secure` outside local dev; every non-GET also needs `X-CSRF-Token`, an HMAC of the session token | `tests/test_auth.py`; E: T-final ("state change without CSRF token: 403 CSRF_FAILED") |
| T-11 | Tampering | Stored XSS through a filename or case title rendered in the HTML report | All values are passed through `html.escape`; the report also sends a CSP with no script source | W: `test_html_report_escapes_stored_values` |
| T-12 | Information disclosure | Passwords, tokens or stack traces leak through error responses or the audit log | One error shape with fixed messages; validation errors list field names, never submitted values; stack traces go to the server log only, linked by `request_id`; audit details pass through redaction | `tests/test_errors.py`; E: T6 ("passwords absent: True"), T-final ("no error leaks stack traces, SQL or paths") |
| T-13 | Denial of service | Huge request bodies or chunk counts exhaust memory or disk | 1 MB JSON limit and 8 MB chunk limit enforced before parsing; chunk layout must add up to the declared size; total size capped by the admin policy | `tests/test_errors.py`; E: T-final (413 for both) |
| T-14 | Tampering | The intake policy is changed quietly to admit a dangerous type, then changed back | Policy is append-only and versioned; only types with a content check can be enabled; each change is audited with before/after values and a reason; each intake decision records the policy version it used | W: `test_admin_policy_change_applies_and_is_traceable`, `test_policy_cannot_allow_a_type_without_a_content_check`; E: T-config |
| T-15 | Injection | SQL injection through any field | Every query is parameterised; usernames, filenames and reasons containing SQL are stored as data | P: `test_injection_strings_are_just_data` |
| T-16 | Denial of service / repudiation | A stolen session or a runaway script hammers sensitive actions (exports, verifies, transfers, account creation) to exfiltrate reports, load the server or bury real events in the audit log | Per-user sliding one-minute limit on each sensitive action, checked after the role check; `429 RATE_LIMITED` with `Retry-After`; the first refusal of a burst is audited once as `rate_limit.exceeded`, so the burst is visible without flooding the chain; one user's burst doesn't block anyone else | `tests/test_rate_limits.py` (`test_sensitive_action_returns_429_with_retry_after_and_logs_once`, `test_one_users_burst_does_not_block_another`, `test_denied_requests_get_403_and_do_not_spend_the_budget`); E: T-rate |
| T-17 | Repudiation | A failed verification is later re-run until it passes, and the earlier failure is lost | Every verify is saved in the append-only `verification_results` table (same triggers and grants as the other history tables) and audited with its severity; the dashboard compares any two runs | W: `test_history_keeps_both_results_for_comparison`; P: `test_verification_history_is_kept_in_order`; E: T-history |

## Accepted risks

These are known and documented in [LIMITATIONS_AND_ETHICS.md](LIMITATIONS_AND_ETHICS.md):

- A database superuser can rewrite a whole chain consistently from the first edited entry onwards. Detecting that needs the chain head to be anchored somewhere outside the database (printed, emailed or timestamped), which this version does not do.
- Evidence bytes are stored unencrypted on disk. Disk encryption is left to the host.
- The login and per-action rate limiters are in memory and per process.
