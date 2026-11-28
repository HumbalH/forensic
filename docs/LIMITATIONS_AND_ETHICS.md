# Limitations and ethics statement

## Technical limitations

**Chain anchoring.** The audit, custody and note chains detect any edit made by someone who changes only some rows. A database superuser who rewrites every entry from the edit onwards, recomputing each hash, produces a chain that verifies. Closing this needs the latest `entry_hash` to be published somewhere the database administrator cannot reach (an RFC 3161 timestamp, a signed email, a printed log). The export includes the head hash so a team can do this by hand, but the system does not do it automatically.

**No signatures.** Hashes prove that data has not changed since it was recorded. They do not prove who recorded it. Custody events and reports are not digitally signed with a per-user key, so authorship rests on the session and the audit log.

**Storage is not encrypted.** Evidence chunks are written to `backend/evidence_storage` in the clear. On a shared or portable machine, full-disk encryption is required. Tampering with these files is detected; reading them is not prevented.

**Single node.** The login rate limiter and the per-action limits live in process memory. They reset on restart and are not shared between worker processes, so with several workers each one allows the full budget. Because every request arrives through the Next.js proxy from the same address, the login limiter limits per username rather than per client.

**Severity is advice, not a finding.** Severity and recommended action come from a fixed table keyed by rule name. They say how serious that kind of result usually is and what to do first; they don't replace an investigator's judgement about a particular item.

**Sessions.** A session lasts a fixed time after login (60 minutes by default) with no idle timeout, and a user cannot see or end their other sessions.

**No password reset or account disabling in the UI.** Administrators can create accounts but cannot reset passwords or disable accounts from the interface. Disabling is supported in the database and takes effect immediately for live sessions.

**Audit and action are separate writes.** The audit entry and the action it records are written in separate transactions. If the audit write fails the request fails, but a crash between the two could leave an action without its entry. Finalize is the exception: seal, manifest and intake custody event are one transaction.

**Content checks are shallow.** Type checks look at magic bytes and UTF-8 validity. A file can start with a valid PDF header and still be malformed or malicious inside. ForensicVault stores evidence; it never opens, parses or executes it, and analysts should open files only in an isolated environment.

**Small-sample measurements.** Latency and detection figures in [evaluation/RESULTS.md](evaluation/RESULTS.md) come from the small files in `sample_data/` on one laptop. Hashing cost grows linearly with file size; a 2 GB image takes seconds, not milliseconds, to verify.

**Not production hosting.** HTTPS, HSTS and `Secure` cookies are supported, but local development runs over plain HTTP with `COOKIE_SECURE=false`. Hosting, backups and key management are out of scope per the proposal.

## Ethics

**Purpose.** ForensicVault exists to make evidence handling more accountable: it records who touched what, and it refuses to let records be changed quietly. It does not analyse evidence, identify people or make findings. Those remain human decisions.

**Data minimisation.** The audit log records actions, rules and identifiers, not content. Passwords and tokens are redacted at write time, failed-login usernames are fingerprinted rather than stored, validation errors never echo submitted values, and reports withhold the contents of sealed notes. Evidence files themselves may contain personal data of victims, suspects or bystanders; the system limits who can reach them but cannot judge whether collecting them was lawful.

**Separation of duties.** No single account can both handle evidence and review the audit of that handling. This protects analysts as much as it checks them: an honest record is their defence against later accusations.

**Sample data.** Everything in `sample_data/` was created for this project. The PCAP files contain synthetic packets, the log only uses private (192.168.0.0/16) and documentation (203.0.113.0/24) addresses, the PDF is an empty one-page document, and no real person's data is included. The evaluation never contacts any host other than the local API.

**Limits of a "verified" verdict.** `VERIFIED_AUTHENTIC` means the stored bytes match what was taken in and the records are internally consistent. It does not mean the evidence is true, complete or lawfully obtained, and reports should not be presented as if it did.

**Misuse.** The same controls that protect evidence could be used to lock away material that should be disclosed. Access to an instance should be governed by the organisation's disclosure obligations, and administrators should review membership regularly.
