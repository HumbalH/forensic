# Demonstration script (about 13 minutes)

Follows the proposal's illustrative example: a normal sample, an adverse sample, an unauthorised attempt, a sanitised report, and a traceable rule change.

## Before the demo (not timed)

1. `docker compose up -d --wait`, start the API (`uvicorn app.asgi:app` in `backend/`) and the frontend (`npm run dev` in `frontend/`).
2. Have four accounts ready: `admin` (admin), `alice` and `bob` (analysts), `victor` (viewer). Create them in **Administration → User accounts**.
3. Open three browser profiles or private windows so you can switch users without signing out: admin, alice, victor.
4. Open a terminal at the repo root for the tamper step.
5. Run the backend tests once so the passing output is on screen to show at the end.

## 1. Roles and setup (2 min)

- **Admin window.** Show the header badge "Administrator". Open **Administration**: users, case membership, intake policy with version history. Point out there is no upload panel for an admin: separation of duties.
- **Alice window.** Create case `DEMO-001`. Analysts are added to their own case automatically.
- **Admin window.** Add `bob` as analyst and `victor` as viewer to `DEMO-001`, accepting the confirmation each time.

## 2. Normal sample (2 min)

- **Alice.** Upload `sample_data/network_traffic.pcap`. Point out the chunk counter, then the file SHA-256 and manifest SHA-256.
- Upload `sample_data/syslog_extract.log` the same way; it is used for the custody step.
- Click **Verify Hash Integrity**: three PASS lines with rule names, both hashes, the chunk count and the time taken.
- In the terminal, show that the hash is the file's real SHA-256:
  ```bash
  shasum -a 256 sample_data/network_traffic.pcap
  ```

## 3. Adverse samples (3 min)

- **Disguised file.** Copy `sample_data/evidence_photo.png` to a file named `report.pdf` and upload it. It is refused: "The content does not start with a application/pdf signature". The item stays in the list as **rejected** with rule `file.signature_mismatch`.
- **Tampered evidence.** In the terminal, flip one byte of the stored file. The newest folder is the one just uploaded:
  ```bash
  cd backend/evidence_storage && ls -t | head -3
  printf 'X' | dd of=<folder>/0.chunk bs=1 seek=40 conv=notrunc
  ```
  Back in Alice's window, click **Verify** on the pcap from step 2. The result is red: `evidence.chunk_altered: Chunk 0 no longer matches its SHA-256 recorded at intake`, with the calculated and recorded hashes side by side. Point out that it names the chunk, not just "unsafe". The badge now reads **✕ Critical** and the recommended action says to treat the copy as compromised and re-acquire it.
- **Compare in the history.** Scroll to **Verification history** under the pcap. Both runs are there, newest first. The comparison of the two newest is shown already: Result PASS → FAIL, Severity No issues → Critical, the calculated SHA-256 and `chunks.intact` marked **Changed**. Tick two other runs to compare those instead.
- **Dashboard.** Set the severity filter to **Needs attention**: only the tampered pcap and the rejected `report.pdf` remain, worst first.

## 4. Custody and notes (2 min)

- **Alice.** Select `syslog_extract.log` and open **Chain of Custody**. Show that `victor` is not offered as a recipient (viewers cannot hold evidence). Transfer to `bob` with a reason and confirm. Show event #2 with "alice → bob", its hash and the previous hash. Show that "Transfer Custody" has gone, because Alice no longer holds it.
- **Alice.** Seal a note. Show the confirmation that sealed notes cannot be edited, then the content hash and seal hash.

## 5. Unauthorised access (1 min)

- **Victor window.** Victor sees the case and custody history but no upload panel, no notes tab and no report buttons.
- Show the server enforces it, not just the UI. In Victor's browser console:
  ```js
  fetch(location.origin + "/api/v1/cases/<case-id>/report").then(r => r.json()).then(console.log)
  ```
  Result: `403 FORBIDDEN, "You do not have access to this resource."`

## 6. Report and audit (2 min)

- **Alice.** Click **Report**. The verdict is `INTEGRITY_COMPROMISED`, the findings table names the tampered pcap and its rule, and the recommended action says to quarantine it. Download the **PDF**. Point out that note contents are withheld and the report SHA-256 is printed.
- **Admin.** Open **System Audit Trail**. Filter `access.denied` to show Victor's attempt with the permission it lacked. Filter `custody.transfer`. Click **Verify chain**, then **Export full log (JSON)**.

## 7. Traceable rule change (1 min)

- **Admin.** In **Intake policy**, untick `.pcap`, give the reason "Demo: stop accepting captures" and save. Version history shows the new version and who made it.
- **Alice.** Try to upload `network_traffic.pcap` again: refused with `file.type_not_allowed`.
- **Admin.** In the audit log, filter `config.change` to see the before and after values. Filter `evidence.intake_rejected` and expand the latest entry: `policy_config_version` matches the new version.
- Restore `.pcap`.

## 8. Evidence of testing (30 s)

Show `docs/evaluation/RESULTS.md`: 11 of 11 cases passing, 9/9 adverse samples detected, 0/40 false positives, verification latency, the history check (T-history) and the rate-limit check (T-rate: 30 exports, then 429). Mention the 328 automated tests and the restart-recovery case.

## If something goes wrong

- "The service is temporarily unavailable": Postgres is not running. `docker compose up -d --wait`.
- 429 on login: too many wrong passwords. Wait the time shown or restart the API.
- The tamper step changed the wrong folder: run Verify on each item; only the edited one fails. Re-upload to continue.
