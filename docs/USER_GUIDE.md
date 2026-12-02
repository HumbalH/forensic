# User and administrator guide

Installation is in the [README](../README.md#setup-macos). This guide starts from a running system at http://localhost:3000.

## Roles

| You are | You can | You cannot |
| --- | --- | --- |
| **Analyst** | Create cases, take in evidence, verify it, hand it over, seal notes, export reports, on cases you belong to | See other cases, read the audit log, manage users or policy |
| **Viewer** | Read cases, evidence and custody history on cases you belong to | Upload, transfer, read sealed notes, export reports |
| **Administrator** | Manage users, case membership and the intake policy; read and export the audit log; verify evidence and export reports on any case | Upload evidence, hold or transfer custody, read sealed notes |

The administrator restrictions are deliberate. The person who reviews the audit log must not be able to create the events in it.

## Analyst guide

### Take in evidence

1. Select the case at the top of **Investigations & Evidence**. If it is not listed, ask an administrator to add you to it.
2. In **Secure Evidence Intake**, choose the file. Accepted types are PDF, PNG, JPG, ZIP, PCAP/PCAPNG, TXT and LOG, minus anything the administrator has switched off.
3. Click **Start Intake & Chunk Upload**. The file is sent in 512 KB pieces and the bar shows the chunk count.
4. When it finishes you see the file's SHA-256 and the manifest's SHA-256. Record the file hash in your case notes if your procedure requires it.

If intake is refused, the message names the rule. Common ones:

| Message | Meaning | What to do |
| --- | --- | --- |
| `file.type_not_allowed` | The extension is not in the current policy | Ask the administrator, or package the file as ZIP if policy allows |
| `file.type_mismatch` / `file.signature_mismatch` | The content is not what the extension claims | Check you have the right file; do not rename it to get past the check |
| `file.name_path` / `file.name_characters` | The name contains `/`, `\` or hidden characters | Rename the file to plain characters |
| `file.too_large` | Over the administrator's size limit | Ask the administrator |
| `evidence.size_mismatch` | Fewer bytes arrived than the browser declared | Upload again; the rejected item stays visible with its reason |

A rejected item is kept in the list with its rule so the attempt is on record.

### Verify evidence

Select the item and click **Verify Hash Integrity**. The server re-reads every stored chunk and runs three checks:

- `evidence.hash_intact`: the whole file matches its sealed SHA-256
- `chunks.intact`: each chunk matches the hash recorded when it arrived
- `manifest.intact`: the stored manifest has not been edited

If any fails, the headline names the first chunk that differs (for example "Chunk 1 no longer matches its SHA-256 recorded at intake"). Treat the item as compromised, do not rely on it, and tell your administrator. The attempt is already in the audit log.

Every result has a **severity** and a **recommended action**, shown under **Current assessment**:

| Severity | Meaning | Typical action |
| --- | --- | --- |
| ✕ Critical | The stored bytes no longer match the seal | Isolate the storage and re-acquire the item from its source |
| !! High | A sealed record or chain was edited | Escalate to an administrator; don't issue a report |
| ! Medium | The content doesn't match its declared type | Examine the real type in an isolated environment |
| i Low | Refused by policy or a malformed upload | Submit again in an accepted form |
| ✓ No issues | Passed | None |

Items that are sealed but never verified show **○ Not verified**. **Confidence** says how sure the check is: *certain* for hash comparisons, *high* for content checks a crafted file could get past.

### Compare results in the history

Each verify is saved. **Verification history** under the item lists every run, newest first, with who ran it, the result, severity, rule and time taken. The two newest runs are compared by default; tick any two to compare those instead. The comparison marks each field **Changed** or **Same**, so after a tamper you can see exactly what moved from PASS to FAIL and which hash changed. Viewers can read the history but can't run a verify.

### Hand over custody

Only the current holder sees **Transfer Custody**. Choose an analyst on the same case, give a reason of at least 3 characters, and confirm. The transfer is added to the hash-chained history and cannot be undone. To get the item back, the new holder transfers it to you.

If two people act at once you may see "Custody changed while this transfer was being made". Reload the page and check who holds the item now.

### Seal a note

Open **Sealed Notes**, write the observation and confirm. Sealed notes can never be edited or deleted. If you made a mistake, seal a second note that corrects the first. Only analysts on the case can read notes; administrators cannot.

### Export a report

The case card has **Report** (HTML in a new tab), **PDF** and **JSON**. Every export re-verifies every item at that moment, so the verdict is current:

- `VERIFIED_AUTHENTIC`: every sealed item, custody chain and note chain checks out
- `INTEGRITY_COMPROMISED`: at least one finding; the findings table names the item, the area and the rule
- `NO_SEALED_EVIDENCE`: nothing sealed yet

Reports never include note contents. The `report_sha256` at the top covers the JSON form, so a recipient can tell whether it was edited.

### Find evidence

Use the filter box above the evidence list to search by file name or by the first characters of a SHA-256, the status menu to show only sealed, uploading or rejected items, and the severity menu to show one severity or everything that **Needs attention** (anything above "No issues"). The list is sorted worst first, and the line above it counts the items that need attention and the sealed items not verified yet.

### Too many requests

Sensitive actions such as exports, verifies, transfers and note seals have a per-user limit per minute. If you hit it, the page says "Too many requests for this action. Try again in N seconds." Wait that long; other users aren't affected.

## Administrator guide

### Users

**Administration → User accounts.** Enter a username (3 to 64 lower-case letters, digits, `.`, `_`, `-`), an initial password of at least 12 characters, and a role. Give the password to the person over a separate channel. Passwords are stored as Argon2id hashes and never written to the audit log.

The very first administrator is created from the command line, because no one can sign in yet:

```bash
cd backend && source .venv/bin/activate
python -m scripts.create_user --username admin --role admin
```

### Case membership

**Administration → Case membership.** Choose the case, the user and the case role. A viewer account can only be a viewer on a case. Administrators are not added to cases because they can already see all of them. Analysts who create a case are added to it automatically.

### Intake policy

**Administration → Intake policy** sets the maximum upload size and which file types are accepted. Only types the engine has a content check for can be ticked. A reason is required.

Saving creates a new numbered version; nothing is overwritten. The version history lists who changed what and why, the audit log has a `config.change` entry with the before and after values, and every later intake records the version that accepted or rejected it. If someone else saved a change while you were editing, you get a conflict message; reload and apply your change again.

### Audit log

**System Audit Trail** lists every security-relevant event, newest first. Filter by action name such as `custody.transfer`, `access.denied`, `config.change` or `evidence.verify`.

- **Verify chain** re-hashes every entry and reports the first one that does not match.
- **Export full log (JSON)** downloads every entry with its hashes and the verification result. Anyone with the file can re-check it without the server; `scripts/run_evaluations.py` contains a stand-alone checker (`independent_chain_check`).

`outcome` is `success`, `denied` (a rule refused it) or `failure` (a check found a problem, such as a hash mismatch).

## Recovery

| Situation | What to do |
| --- | --- |
| API stopped or the laptop restarted | Start Postgres (`docker compose up -d --wait`) and the API again. Sessions, evidence and all chains are in the database and on disk, so users stay signed in until their session expires. The evaluation's T-final case tests this. |
| "The service is temporarily unavailable" (503) | The API cannot reach the database. Start it, check `DATABASE_URL` in `backend/.env`. The API recovers without a restart. |
| A user is locked out after failed logins (429) | Wait the number of seconds shown; the limit is 5 failures per 5 minutes per username. Restarting the API also clears it. |
| "Too many requests for this action" (429) | A per-user limit on a sensitive action was hit. Wait the seconds shown. If a legitimate workload needs more, raise that action in `ACTION_RATE_LIMITS`. Each burst appears once in the audit log as `rate_limit.exceeded`. |
| A user forgot their password | Create a new account for them; there is no reset flow in this version. |
| Verify reports `evidence.chunk_*` or `manifest.*` | Do not repair the file in place. Keep the evidence storage folder as it is, export the report and audit log, and investigate how the disk was changed. |
| Audit chain verification fails | The database was edited outside the application. Export the log immediately; the first failing `sequence_no` marks where the edit begins. Restore from backup and compare. |
| Upload interrupted part-way | The item stays `uploading`. Start a fresh intake; re-sent chunks with identical bytes are accepted, different bytes are refused. |
| Server error with a `request_id` | Search the API's console output for that ID to find the stack trace. Users only ever see the ID. |

### Backups

Back up two things together: the database (`docker compose exec db pg_dump -U postgres forensicvault > backup.sql`) and the `backend/evidence_storage` folder. Restoring one without the other will make verification fail for the missing half, which is the correct outcome.

## Running the evaluation

See [TEST_PLAN.md](TEST_PLAN.md#running-it). To avoid adding evaluation accounts to your working database, create a separate one first:

```bash
docker compose exec -T db psql -U postgres -c "create database forensicvault_eval"
docker compose exec -T db psql -U postgres -d forensicvault_eval < db/schema.sql
```

then run `create_user` and the runner with `DATABASE_URL` pointing at `forensicvault_eval`.
