# Frontend manual test checklist

A step-by-step pass over every screen, for every role. Each step says what to do and what you should see. Tick the box when it matches; if it doesn't, note the step number and what you saw.

Paths are from the repo root. The sample files are in `sample_data/`.

---

## 0. Setup

- [ ] **0.1** Start Postgres: `docker compose up -d --wait`
- [ ] **0.2** Start the API in `backend/` with the venv active: `uvicorn app.asgi:app --reload`. Open http://127.0.0.1:8000/api/v1/health; it should return OK.
- [ ] **0.3** Start the frontend in `frontend/`: `npm run dev`, then open http://localhost:3000
- [ ] **0.4** If the admin doesn't exist yet: `python -m scripts.create_user --username admin --role admin`
- [ ] **0.5** Use three separate browser windows (normal, private, and a second browser) for **admin**, **analyst1** and **viewer1**, so you don't have to sign out to switch users.
- [ ] **0.6** Keep DevTools open (F12) on the **Console** and **Network** tabs throughout. There should be no red errors in the console at any step unless the step expects one.

---

## 1. Login and session

- [ ] **1.1** Opening http://localhost:3000 while signed out redirects to `/login`.
- [ ] **1.2** Submit with an empty username and password → "Enter a valid username and password." No request is sent (check the Network tab).
- [ ] **1.3** Wrong password for `admin` → a generic error. It must not say whether the username exists.
- [ ] **1.4** A username that doesn't exist → **the same** generic error as 1.3.
- [ ] **1.5** Enter a wrong password 5 times in a row → the 6th attempt is refused with a rate-limit message and a wait time (429). Restart the API or wait 5 minutes to continue.
- [ ] **1.6** Sign in as `admin` with the correct password → the dashboard loads and the header badge says **Administrator**.
- [ ] **1.7** DevTools → Application → Cookies: `fv_session` is **HttpOnly** and **SameSite=Strict**.
- [ ] **1.8** Reload the page → you are still signed in.
- [ ] **1.9** Click **Sign out** → you return to `/login`. Press Back → you can't see the dashboard; it redirects to login again.

---

## 2. Administrator: users and membership

Sign in as `admin`.

- [ ] **2.1** The **Investigations & Evidence**, **System Audit Trail** and **Administration** tabs are all visible.
- [ ] **2.2** There is **no** evidence upload panel anywhere for the admin (separation of duties).
- [ ] **2.3** **Administration → User accounts**: create `analyst1` (analyst), `analyst2` (analyst) and `viewer1` (viewer), each with a password of at least 12 characters. A confirmation dialog appears before each one is created. Accept it.
- [ ] **2.4** Try to create a user with an 11-character password → refused, with a clear message.
- [ ] **2.5** Try the username `Bad Name!` → refused (only lower-case letters, digits, `.`, `_` and `-` are allowed).
- [ ] **2.6** Try to create `analyst1` again → refused as a duplicate. No second account appears in the list.
- [ ] **2.7** Press **Cancel** on the confirmation dialog → nothing is created.

---

## 3. Analyst: create a case

Sign in as `analyst1` in the second window.

- [ ] **3.1** The badge says **Forensic Analyst**. The **Administration** tab is **not** shown, and neither is **System Audit Trail**.
- [ ] **3.2** With no cases yet, you see "Create a case to start your digital investigation."
- [ ] **3.3** Click **Create Case** with an empty case number or title → "Please provide both case number and title."
- [ ] **3.4** Create the case `DEMO-001`, titled "Operation CyberTrace Evidence" → it appears in the case selector and is selected.
- [ ] **3.5** Try to create `DEMO-001` again → refused as a duplicate.

### Back in the admin window

- [ ] **3.6** **Administration → Case membership**: add `analyst2` as **analyst** and `viewer1` as **viewer** to `DEMO-001`. Accept the confirmation each time.
- [ ] **3.7** `viewer1` cannot be added with the analyst role; only viewer is offered or accepted.
- [ ] **3.8** Add `analyst2` to `DEMO-001` as analyst a second time → "analyst2 is already analyst on this case." Nothing changes.
- [ ] **3.9** Add `analyst2` again as **viewer** → accepted. The audit log shows `case.member_role_change` with `previous_role: analyst`. Set them back to analyst.

---

## 4. Evidence intake (normal samples)

As `analyst1`, with `DEMO-001` selected:

- [ ] **4.1** Choose `sample_data/network_traffic.pcap` and click **Start Intake & Chunk Upload**. The progress text moves through "Initializing Intake Record on Server…" and "Verifying Chunks & Sealing SHA-256 Manifest…", then shows "Evidence cryptographically sealed."
- [ ] **4.2** **File SHA-256** and **Manifest SHA-256** are shown, and the item appears in the list with the status **Sealed**.
- [ ] **4.3** In a terminal, run `sha256sum sample_data/network_traffic.pcap` (on macOS, `shasum -a 256`). It matches the **File SHA-256** exactly.
- [ ] **4.4** Upload `sample_data/syslog_extract.log`, `sample_data/incident_report.pdf` and `sample_data/evidence_photo.png`. Each one is sealed.
- [ ] **4.4b** Click **Show SHA-256 manifest (FR-3)** under the digest → PASS `manifest.intact`, the manifest SHA-256, and one row per chunk with its size and SHA-256.
- [ ] **4.5** Select the pcap and click **Verify Hash Integrity**. You see three PASS lines, `evidence.hash_intact`, `chunks.intact` and `manifest.intact`, along with the hashes and the time taken.

---

## 5. Evidence intake (adverse samples)

- [ ] **5.1 Disguised file:** `cp sample_data/evidence_photo.png /tmp/report.pdf`, then upload `/tmp/report.pdf`. It is refused with a message about the content not matching `application/pdf`. The item stays in the list as **Rejected**, with rule `file.signature_mismatch` or `file.type_mismatch`.
- [ ] **5.2 Disallowed type:** upload any `.exe` or `.docx` file → refused with `file.type_not_allowed`.
- [ ] **5.3 Empty file:** `touch /tmp/empty.log` and upload it → refused with a clear reason, not a crash.
- [ ] **5.4 Duplicate upload:** upload `network_traffic.pcap` a second time. Either way is acceptable, but it must be clear: it is accepted as a separate item with the **same** SHA-256, or it is flagged. The page must not break.
- [ ] **5.5 Tampered stored evidence:**
  ```bash
  cd backend/evidence_storage && ls -t | head -5
  # choose the folder of the pcap from step 4.1
  printf 'X' | dd of=<folder>/0.chunk bs=1 seek=40 conv=notrunc
  ```
  Click **Verify Hash Integrity** on that pcap. The result is **red**, with rule `evidence.chunk_altered`, and names *which* chunk changed. It shows the calculated and recorded hashes, not just "unsafe".
- [ ] **5.6** Verify another, untouched item → it still passes. Only the tampered item fails, so there are no false alarms.

---

## 6. Evidence list filters

- [ ] **6.1** Type `syslog` in "Filter by name or SHA-256 prefix" → only the log file is listed.
- [ ] **6.2** Paste the first 8 characters of the pcap's SHA-256 → only the matching item(s) are listed.
- [ ] **6.3** Type `zzzz` → "No evidence matches the filter."
- [ ] **6.4** Change the status menu to **Rejected** → only the disguised file from 5.1 is shown. **Sealed** → only sealed items. **All statuses** → everything.
- [ ] **6.5** Type `<script>alert(1)</script>` in the filter box → the text is shown literally and no alert pops up.

---

## 7. Chain of custody

As `analyst1`, select `syslog_extract.log` and open the **Chain of Custody** tab:

- [ ] **7.1** Event #1 (intake) is shown with an **Event Hash**; its **Prev Hash** is empty or genesis.
- [ ] **7.2** In **Select recipient…**, `viewer1` is **not** offered, and neither is `analyst1` (yourself). `analyst2` is offered.
- [ ] **7.3** Click **Confirm & Sign Transfer** without a recipient or reason → "Please select a recipient and provide a transfer reason."
- [ ] **7.4** Use the 2-character reason `ok` → refused (the minimum is 3 characters).
- [ ] **7.5** Transfer to `analyst2` with a proper reason. A confirmation dialog warns that the transfer cannot be undone. **Cancel** first: nothing changes.
- [ ] **7.6** Transfer again and accept → event #2 shows "analyst1 → analyst2". Its **Prev Hash** equals event #1's **Event Hash**.
- [ ] **7.7** The **Transfer Custody** form is now gone for `analyst1`, because they no longer hold the item.
- [ ] **7.8** Sign in as `analyst2` (or use another window) → `analyst2` now sees **Transfer Custody** for this item and can transfer it back.

### Concurrency (T4)

- [ ] **7.9** Open the same item as its current holder in **two tabs**. In both, fill a transfer to the other analyst, then click submit in both as fast as you can. One succeeds; the other shows "Custody changed while this transfer was being made. Reload and try again." After a reload, the chain has exactly one new event.

---

## 8. Sealed notes

As an analyst on the case, select any sealed item and open **Sealed Notes**:

- [ ] **8.1** With no notes yet, you see "No sealed notes recorded for this evidence."
- [ ] **8.2** Click **Seal & Store Note** with empty text → refused.
- [ ] **8.3** Write a note and seal it. A confirmation dialog says the note can never be edited or deleted. Accept it → the note appears with **Content SHA-256** and **Seal Hash**.
- [ ] **8.4** Seal a second note → its seal links to the first, and no edit or delete button exists on either note.
- [ ] **8.5** Write the note `<img src=x onerror=alert(1)>` → it is shown as plain text and no alert appears.
- [ ] **8.6** As admin, filter the audit log for `note.read` → one row per time the Sealed Notes tab was opened, with `notes_returned` but **no note text**.

---

## 9. Restricted viewer

Sign in as `viewer1` in the third window:

- [ ] **9.1** The badge says **Restricted Viewer**. Only cases where `viewer1` is a member are listed (`DEMO-001`).
- [ ] **9.2** The evidence list and custody history are visible.
- [ ] **9.3** There is **no** upload panel, **no** Transfer Custody form, **no** Sealed Notes tab, and **no** Report, PDF or JSON buttons.
- [ ] **9.4** The **System Audit Trail** and **Administration** tabs are not shown.
- [ ] **9.5** **The server enforces it, not just the UI.** Copy the case ID from the Network tab (any `/cases/<id>` request), then in the Console run:
  ```js
  fetch("/api/v1/cases/<case-id>/report").then(r => r.status + " " + r.statusText).then(console.log)
  ```
  This gives **403**, with the generic message "You do not have access to this resource." No report data is returned.
- [ ] **9.6** Same as 9.5, but with a made-up case ID such as `00000000-0000-0000-0000-000000000000` → **the identical 403**, so you can't tell whether the case exists.
- [ ] **9.7** In the Console, run `fetch("/api/v1/audit/events").then(r => console.log(r.status))` → **403**.

### Analyst outside the case

- [ ] **9.8** As admin, create `analyst3` (analyst, **not** added to `DEMO-001`). Sign in as `analyst3` → `DEMO-001` is not listed ("No cases found for your account." or only their own cases).

---

## 10. Reports (FR-7)

As `analyst1`, on the `DEMO-001` case card:

- [ ] **10.1** Click **Report** → an HTML report opens in a new tab. Because of step 5.5, the verdict is **INTEGRITY_COMPROMISED**. The findings table names the tampered pcap and the rule `evidence.chunk_altered`, and the recommended action is to quarantine it.
- [ ] **10.2** The report does **not** contain the note text you wrote in step 8. Note contents are withheld.
- [ ] **10.3** Click **PDF** → a valid PDF downloads and opens, with the same verdict and a printed **report SHA-256**.
- [ ] **10.4** Click **JSON** → a JSON file downloads containing `report_sha256`, the verdict, the findings and the rule names.
- [ ] **10.5** Restore the tampered byte (`printf '<original byte>' | dd ...`), or start a new case with clean evidence. The report then says **VERIFIED_AUTHENTIC** with 0 findings.
- [ ] **10.6** On a new case with no sealed evidence, the report says **NO_SEALED_EVIDENCE**.

---

## 11. Audit trail (FR-6, T6)

Sign in as `admin` and open **System Audit Trail**:

- [ ] **11.1** Newest events are shown first. Each row has Time, Action, Outcome (green for success, amber for denied, red for failure), Role, Rule and Hash.
- [ ] **11.2** **Switch from Investigations to System Audit Trail once** → exactly **one** new `audit.read` row appears, not two. Switch away and back again → one more row, which is correct because that is a new read.
- [ ] **11.3** Filter `auth.login` → you see successful logins and the failed or rate-limited attempts from section 1.
- [ ] **11.4** Filter `access.denied` → `viewer1`'s attempts from 9.5–9.7 appear, with the permission they lacked.
- [ ] **11.5** Filter `custody.transfer` → successful transfers, and the denied ones from 7.3–7.4 with their rule.
- [ ] **11.6** Filter `evidence.verify` → the failed verification from 5.5 shows outcome **failure** and the rule `evidence.chunk_altered`.
- [ ] **11.7** Filter `Auth.Login` (capital letters) or `drop table` → "Enter an action like auth.login." No request is sent.
- [ ] **11.8** Clear the filter → **Show older** loads the next 25 entries below the current ones, with no duplicates.
- [ ] **11.9** Click **Verify chain** → it reports all N entries intact.
- [ ] **11.10** Click **Export full log (JSON)** → a file downloads. Open it: it contains every entry with `previous_hash` and `entry_hash`, plus a verification block. Search it for one of the passwords you set in section 2: **not found**.

---

## 12. Intake policy change (traceable config)

As `admin`, open **Administration → Intake policy**:

- [ ] **12.1** The current version number and version history are shown. Before any change, you see "No changes yet. The built-in defaults apply."
- [ ] **12.2** Untick `.pcap` and try to save with no reason → refused.
- [ ] **12.3** Untick `.pcap` with the reason "Demo: stop accepting captures" and accept the confirmation → a new version appears in the history, with your username and the reason.
- [ ] **12.4** Set the max size to `abc` or `0` → "Enter a size in MB." or a range error.
- [ ] **12.5** As `analyst1`, upload `network_traffic.pcap` → refused with `file.type_not_allowed`.
- [ ] **12.6** As `admin`, filter the audit log for `config.change` → the before and after values are shown. Filter `evidence.intake_rejected` and expand the latest entry: its `policy_version` matches the new version.
- [ ] **12.7 Oversized file:** set the max size to **1 MB**. Make a 2 MB file with `yes "test line" | head -c 2000000 > /tmp/big.log` and upload it as `analyst1` → refused with `file.too_large`.
- [ ] **12.8** Restore `.pcap` and the original size limit, then upload the pcap again → accepted.
- [ ] **12.9** Open the policy form in two admin tabs, then save in tab A and then in tab B → tab B gets a conflict message rather than silently overwriting A.

---

## 13. Error handling and recovery (T-final)

- [ ] **13.1** While signed in, stop the **API** (Ctrl+C on uvicorn) and click around → you get friendly error messages, with no stack traces or raw HTML error pages.
- [ ] **13.2** Start the API again and reload → you are **still signed in** and all cases, evidence and chains are intact. Run **Verify chain** → still intact.
- [ ] **13.3** Stop **Postgres** (`docker compose stop db`) → actions show "The service is temporarily unavailable". Start it again (`docker compose start db`) → the app works again **without restarting the API**.
- [ ] **13.4** Interrupt an upload: start uploading a larger file, then stop the API halfway. Restart the API → the item stays **Uploading**. Starting a fresh intake works.
- [ ] **13.5** In the Network tab, inspect any failed response → the JSON has a stable `code` (e.g. `FORBIDDEN` or `VALIDATION_ERROR`) and a `request_id`, and no internal paths or traceback.

---

## 14. Browser security checks (DevTools)

- [ ] **14.1** Response headers on any page include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`.
- [ ] **14.2** **CSRF:** in the Console, while signed in as an analyst, send a POST **without** the CSRF header:
  ```js
  fetch("/api/v1/cases", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({case_number: "X-1", title: "csrf test"})}).then(r => r.json()).then(console.log)
  ```
  The request is refused with a CSRF error code, and no case is created.
- [ ] **14.3** Session expiry: set `SESSION_TTL_MINUTES=1` in `backend/.env`, restart the API, sign in, wait 2 minutes and click something → you are sent back to login. Restore the setting afterwards.
- [ ] **14.4** Nothing sensitive is stored in **Local Storage** or **Session Storage** (no tokens or passwords).

---

## 15. Responsive and accessibility

- [ ] **15.1** DevTools device toolbar at **375 px** wide (phone) → login, dashboard, evidence list, custody, notes, audit table and admin forms are all usable. Wide tables scroll inside their box, not the whole page.
- [ ] **15.2** Tablet width (**768 px**) → the layout adapts with no overlapping elements.
- [ ] **15.3** Using only the keyboard, the **Tab** key reaches every button and input on the login page and dashboard, with a visible focus outline. **Enter** submits forms.
- [ ] **15.4** If your OS supports it, switch it to dark mode → all text stays readable.

---

## Result summary

| Section | Passed | Failed | Notes |
| --- | --- | --- | --- |
| 1 Login | / 9 | | |
| 2 Admin users | / 7 | | |
| 3 Cases | / 7 | | |
| 4 Intake normal | / 5 | | |
| 5 Intake adverse | / 6 | | |
| 6 Filters | / 5 | | |
| 7 Custody | / 9 | | |
| 8 Notes | / 5 | | |
| 9 Viewer / access | / 8 | | |
| 10 Reports | / 6 | | |
| 11 Audit | / 10 | | |
| 12 Policy | / 9 | | |
| 13 Recovery | / 5 | | |
| 14 Browser security | / 4 | | |
| 15 Responsive / a11y | / 4 | | |
