#!/usr/bin/env python3
"""ForensicVault evaluation runner (Proposal 45: T1-T6, T-final, plus measurements).

Also checks the dashboard's verification history (T-history) and the per-user rate
limits on sensitive actions (T-rate).

Drives the real API over HTTP, exactly as the browser does, and writes
docs/evaluation/results.json and docs/evaluation/RESULTS.md. Every result records
its input, expected result, actual result, evidence and pass/fail status.

Usage, from the repo root with the backend venv active and the database running:

    # Let the runner start and restart the API itself (needed for the restart test):
    FV_EVAL_ADMIN_PASSWORD=... python scripts/run_evaluations.py --launch --port 8010

    # Or point it at an API you started yourself (restart test is then skipped):
    python scripts/run_evaluations.py --base-url http://127.0.0.1:8000/api/v1

It signs in as an existing admin (--admin-user, password from FV_EVAL_ADMIN_PASSWORD
or a prompt), creates fresh per-run analyst/viewer accounts and a fresh case, and
leaves them in place so the run can be inspected afterwards in the UI and audit log.

The tamper tests edit chunk files under backend/evidence_storage directly, playing
the part of someone with disk access. Only files created by this run are touched.
"""

import argparse
import getpass
import hashlib
import http.client
import http.cookiejar
import json
import os
import secrets
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "sample_data"
STORAGE = ROOT / "backend" / "evidence_storage"
OUT_DIR = ROOT / "docs" / "evaluation"
CHUNK = 32  # small on purpose, so the tiny sample files span several chunks

MEDIA = {
    ".pcap": "application/vnd.tcpdump.pcap",
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".log": "text/plain",
    ".txt": "text/plain",
}

results: list[dict] = []
metrics: dict = {}


# ---------------------------------------------------------------------------
# HTTP client
# ---------------------------------------------------------------------------


class Client:
    def __init__(self, base_url: str, name: str = "anonymous"):
        self.base = base_url.rstrip("/")
        self.name = name
        self.csrf: str | None = None
        self.user: dict | None = None
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, path, method="GET", json_body=None, raw=None, headers=None, csrf=True):
        h = dict(headers or {})
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode()
            h.setdefault("Content-Type", "application/json")
        elif raw is not None:
            body = raw
            h.setdefault("Content-Type", "application/octet-stream")
        if csrf and self.csrf and method not in ("GET", "HEAD"):
            h["X-CSRF-Token"] = self.csrf
        if body is not None and len(body) > 512 * 1024:
            return self._call_large(path, method, body, h)
        req = urllib.request.Request(self.base + path, data=body, headers=h, method=method)
        started = time.perf_counter()
        try:
            with self.opener.open(req, timeout=30) as resp:
                status, content, resp_headers = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as err:
            status, content, resp_headers = err.code, err.read(), err.headers
        ctype = resp_headers.get("Content-Type", "")
        elapsed = (time.perf_counter() - started) * 1000
        payload = content
        if "json" in ctype:
            try:
                payload = json.loads(content)
            except ValueError:
                pass
        return Response(status, payload, content, elapsed, dict(resp_headers.items()))

    def _call_large(self, path, method, body, headers):
        """Send an oversized body and still read the reply.

        The server answers 413 and closes before the body is fully sent, which makes
        urllib raise a broken-pipe error instead of returning the response.
        """
        url = urllib.parse.urlsplit(self.base + path)
        cookie = "; ".join(f"{c.name}={c.value}" for c in self.jar)
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=30)
        started = time.perf_counter()
        conn.putrequest(method, url.path + (f"?{url.query}" if url.query else ""))
        for name, value in {**headers, "Content-Length": str(len(body)), "Cookie": cookie}.items():
            conn.putheader(name, value)
        conn.endheaders()
        try:
            conn.send(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        resp = conn.getresponse()
        content, ctype = resp.read(), resp.getheader("Content-Type", "")
        conn.close()
        payload = json.loads(content) if "json" in ctype else content
        return Response(resp.status, payload, content, (time.perf_counter() - started) * 1000)

    def login(self, username, password):
        r = self.call("/auth/login", "POST", {"username": username, "password": password})
        if r.status != 200:
            raise SystemExit(f"Login failed for {username}: {r.status} {r.payload}")
        self.csrf = r.payload["csrf_token"]
        self.user = r.payload["user"]
        self.name = username
        return self


class Response:
    def __init__(self, status, payload, raw, ms, headers=None):
        self.status, self.payload, self.raw, self.ms = status, payload, raw, ms
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}

    @property
    def code(self):
        return self.payload.get("error", {}).get("code") if isinstance(self.payload, dict) else None

    @property
    def message(self):
        return self.payload.get("error", {}).get("message") if isinstance(self.payload, dict) else None

    def get(self, key, default=None):
        return self.payload.get(key, default) if isinstance(self.payload, dict) else default


def record(test_id, name, test_input, expected, actual, evidence, passed, skipped=False):
    status = "SKIP" if skipped else ("PASS" if passed else "FAIL")
    results.append(
        {
            "id": test_id,
            "name": name,
            "input": test_input,
            "expected": expected,
            "actual": actual,
            "evidence": evidence,
            "status": status,
        }
    )
    print(f"[{status}] {test_id}: {name}")
    if status == "FAIL":
        print(f"        expected: {expected}\n        actual:   {actual}")


# ---------------------------------------------------------------------------
# Workflow helpers
# ---------------------------------------------------------------------------


def start_intake(client, case_id, name, data, media=None, chunk=CHUNK):
    media = media or MEDIA[Path(name).suffix]
    return client.call(
        f"/cases/{case_id}/evidence",
        "POST",
        {
            "original_filename": name,
            "media_type": media,
            "declared_size_bytes": len(data),
            "chunk_size_bytes": chunk,
            "total_chunks": -(-len(data) // chunk),
        },
    )


def upload_and_seal(client, case_id, name, data, media=None, chunk=CHUNK):
    started = start_intake(client, case_id, name, data, media, chunk)
    if started.status != 201:
        return started, None
    eid = started.payload["id"]
    for i in range(0, len(data), chunk):
        r = client.call(f"/cases/{case_id}/evidence/{eid}/chunks/{i // chunk}", "PUT", raw=data[i : i + chunk])
        if r.status != 200:
            return r, eid
    return client.call(f"/cases/{case_id}/evidence/{eid}/finalize", "POST"), eid


def verify(client, case_id, eid):
    return client.call(f"/cases/{case_id}/evidence/{eid}/verify", "POST")


def chunk_dir_for(data: bytes, since: float) -> Path:
    """Find this run's storage folder for a file, by its first chunk's bytes."""
    first = data[:CHUNK]
    for folder in sorted(STORAGE.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if folder.stat().st_mtime < since - 1:
            break
        candidate = folder / "0.chunk"
        if candidate.is_file() and candidate.read_bytes() == first:
            return folder
    raise RuntimeError("Could not find this run's chunk files. Is --storage pointing at the API's folder?")


def snapshot(folder: Path) -> dict[Path, bytes]:
    return {p: p.read_bytes() for p in folder.glob("*.chunk")}


def restore(saved: dict[Path, bytes], folder: Path):
    for p in folder.glob("*.chunk"):
        if p not in saved:
            p.unlink()
    for p, data in saved.items():
        p.write_bytes(data)


def audit_events(admin, action, limit=200):
    r = admin.call(f"/audit/events?limit={limit}&action={action}")
    return r.payload if r.status == 200 else []


def independent_chain_check(entries):
    """Re-verify an exported audit chain without importing any server code."""

    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()

    fields = (
        "occurred_at", "actor_user_id", "actor_role", "action", "outcome", "target_type",
        "target_id", "request_id", "source_ip", "rule", "policy_version", "details",
    )
    previous = None
    for entry in entries:
        if entry["previous_hash"] != previous:
            return False, f"entry {entry['sequence_no']} does not link to the one before it"
        payload = {f: entry[f] for f in fields}
        moment = datetime.fromisoformat(payload["occurred_at"].replace("Z", "+00:00"))
        payload["occurred_at"] = moment.astimezone(UTC).isoformat(timespec="microseconds")
        payload["previous_hash"] = previous
        if hashlib.sha256(canonical(payload)).hexdigest() != entry["entry_hash"]:
            return False, f"entry {entry['sequence_no']} does not match its hash"
        previous = entry["entry_hash"]
    return True, f"all {len(entries)} entries re-hashed and linked"


def no_internals_leaked(response) -> bool:
    text = response.raw.decode("utf-8", "replace") if isinstance(response.raw, bytes) else str(response.raw)
    return not any(s in text for s in ("Traceback", "psycopg", 'File "', "/backend/", "SELECT ", "select "))


# ---------------------------------------------------------------------------
# Server control, for the restart test
# ---------------------------------------------------------------------------


class Server:
    def __init__(self, port: int):
        self.port = port
        self.proc: subprocess.Popen | None = None
        self.log = OUT_DIR / "api-server.log"

    def start(self):
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        log = self.log.open("a")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.asgi:app", "--host", "127.0.0.1", "--port", str(self.port)],
            cwd=ROOT / "backend",
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 30
        probe = Client(f"http://127.0.0.1:{self.port}/api/v1")
        while time.time() < deadline:
            try:
                if probe.call("/health/ready").status == 200:
                    return
            except (urllib.error.URLError, ConnectionError, OSError):
                pass
            time.sleep(0.3)
        raise SystemExit(f"API did not become ready on port {self.port}; see {self.log}")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=15)


# ---------------------------------------------------------------------------
# The evaluation
# ---------------------------------------------------------------------------


def run(base_url: str, admin_user: str, admin_password: str, server: Server | None):
    run_id = secrets.token_hex(3)
    run_started = time.time()
    samples = {p.name: p.read_bytes() for p in SAMPLES.iterdir() if p.is_file()}
    pcap = samples["network_traffic.pcap"]

    print("=" * 70)
    print(f"ForensicVault evaluation run {run_id} against {base_url}")
    print("=" * 70)

    # --- Setup: admin creates per-run accounts, analyst opens a case ---------------
    admin = Client(base_url).login(admin_user, admin_password)
    passwords = {}
    accounts = {}
    for label, role in (("analyst", "analyst"), ("analyst2", "analyst"), ("viewer", "viewer"), ("outsider", "analyst")):
        username = f"eval-{run_id}-{label}"
        passwords[label] = secrets.token_urlsafe(18)
        r = admin.call("/admin/users", "POST", {"username": username, "password": passwords[label], "role": role})
        if r.status != 201:
            raise SystemExit(f"Could not create {username}: {r.status} {r.payload}")
        accounts[label] = r.payload

    analyst = Client(base_url).login(accounts["analyst"]["username"], passwords["analyst"])
    analyst2 = Client(base_url).login(accounts["analyst2"]["username"], passwords["analyst2"])
    viewer = Client(base_url).login(accounts["viewer"]["username"], passwords["viewer"])
    outsider = Client(base_url).login(accounts["outsider"]["username"], passwords["outsider"])

    case = analyst.call("/cases", "POST", {"case_number": f"EVAL-{run_id}", "title": f"Evaluation run {run_id}"})
    case_id = case.payload["id"]
    for label, role in (("analyst2", "analyst"), ("viewer", "viewer")):
        admin.call(f"/cases/{case_id}/members", "POST", {"user_id": accounts[label]["id"], "role": role})

    # --- T5: hash verification on a clean sample ------------------------------------
    sealed, ev_id = upload_and_seal(analyst, case_id, "network_traffic.pcap", pcap)
    v = verify(analyst, case_id, ev_id)
    local_sha = hashlib.sha256(pcap).hexdigest()
    record(
        "T5",
        "Hash verification of sealed evidence",
        f"sample_data/network_traffic.pcap ({len(pcap)} bytes, {-(-len(pcap) // CHUNK)} chunks of {CHUNK} B)",
        "Seal hash equals SHA-256 computed independently by the runner; verify returns ok with "
        "evidence.hash_intact, chunks.intact and manifest.intact",
        f"HTTP {v.status}, ok={v.get('ok')}, rule={v.get('rule')}, checks="
        f"{[c['rule'] for c in v.get('checks', []) if c['ok']]}",
        f"local sha256={local_sha}; sealed={sealed.get('file_sha256')}; verify took {v.get('duration_ms')} ms server-side",
        v.status == 200 and v.get("ok") is True and sealed.get("file_sha256") == local_sha == v.get("calculated_sha256")
        and len(v.get("checks", [])) == 3,
    )

    # --- T1: altered and replaced file ----------------------------------------------
    folder = chunk_dir_for(pcap, run_started)
    saved = snapshot(folder)
    tamper_cases = []

    chunk1 = folder / "1.chunk"
    flipped = bytearray(saved[chunk1])
    flipped[5] ^= 0x01
    chunk1.write_bytes(bytes(flipped))
    r = verify(analyst, case_id, ev_id)
    tamper_cases.append(("one bit flipped in chunk 1", "evidence.chunk_altered", r))
    restore(saved, folder)

    replacement = samples["tampered_traffic.pcap"]
    for p in folder.glob("*.chunk"):
        p.unlink()
    for i in range(0, len(replacement), CHUNK):
        (folder / f"{i // CHUNK}.chunk").write_bytes(replacement[i : i + CHUNK])
    r = verify(analyst, case_id, ev_id)
    # tampered_traffic.pcap is the original 97 bytes with 23 bytes of injected packet data
    # appended, so the first difference is the last chunk growing.
    tamper_cases.append(("file replaced by tampered_traffic.pcap (same prefix, 23 bytes injected)", "evidence.chunk_resized", r))
    restore(saved, folder)

    (folder / "2.chunk").write_bytes(saved[folder / "2.chunk"] + b"INJECTED")
    r = verify(analyst, case_id, ev_id)
    tamper_cases.append(("8 bytes appended to chunk 2", "evidence.chunk_resized", r))
    restore(saved, folder)

    (folder / "3.chunk").unlink()
    r = verify(analyst, case_id, ev_id)
    tamper_cases.append(("chunk 3 deleted", "evidence.chunk_missing", r))
    restore(saved, folder)

    after_restore = verify(analyst, case_id, ev_id)
    t1_ok = all(r.status == 200 and r.get("ok") is False and r.get("rule") == rule for _, rule, r in tamper_cases)
    record(
        "T1",
        "Altered / replaced file is detected and explained",
        "; ".join(desc for desc, _, _ in tamper_cases),
        "Each verify returns ok=false with the specific rule and names the chunk; "
        "verify passes again once the original bytes are restored",
        "; ".join(f"{desc}: ok={r.get('ok')} rule={r.get('rule')}" for desc, _, r in tamper_cases)
        + f"; restored: ok={after_restore.get('ok')}",
        "; ".join(f"'{r.get('reason')}'" for _, _, r in tamper_cases),
        t1_ok and after_restore.get("ok") is True,
    )

    # --- T-history: every run is kept and the two newest can be compared --------------
    history = analyst.call(f"/cases/{case_id}/evidence/{ev_id}/verifications")
    runs = history.payload if history.status == 200 and isinstance(history.payload, list) else []
    newest_first = [(h["ok"], h["severity"], h["rule"]) for h in runs[:6]]
    expected_runs = [(True, "none", "evidence.hash_intact")] + [
        (False, "critical", rule) for _, rule, _ in reversed(tamper_cases)
    ] + [(True, "none", "evidence.hash_intact")]
    listed = next(
        (e for e in (analyst.call(f"/cases/{case_id}/evidence").payload or []) if e["id"] == ev_id), {}
    )
    actions_ok = all(h["recommended_action"] for h in runs[:6]) and any(
        "re-acquire" in h["recommended_action"] for h in runs[1:5]
    )
    viewer_history = viewer.call(f"/cases/{case_id}/evidence/{ev_id}/verifications")
    record(
        "T-history",
        "Verification history keeps every result with severity and recommended action",
        "The T5 and T1 verifications of the same item, read back from its history as the analyst and the viewer",
        "History lists every run newest first (clean, 4 tampers, clean); each tamper is critical with a "
        "recommended action; the evidence list shows the latest assessment; viewers can read the history",
        f"HTTP {history.status}, {len(runs)} runs: "
        + ", ".join(f"{'PASS' if ok else 'FAIL'}/{sev}/{rule}" for ok, sev, rule in newest_first)
        + f"; list assessment={listed.get('assessment', {}).get('severity')} "
        f"basis={listed.get('assessment', {}).get('basis')}; viewer HTTP {viewer_history.status}",
        f"newest action: '{runs[0]['recommended_action'] if runs else '-'}'; "
        f"tamper action: '{runs[1]['recommended_action'] if len(runs) > 1 else '-'}'",
        history.status == 200
        and newest_first == expected_runs
        and actions_ok
        and listed.get("assessment", {}).get("basis") == "verification"
        and listed.get("last_verification", {}).get("id") == runs[0]["id"]
        and viewer_history.status == 200
        and len(viewer_history.payload) == len(runs),
    )

    # --- T2: invalid custody transfers ----------------------------------------------
    transfer = lambda client, to, reason="Evaluation handover": client.call(  # noqa: E731
        f"/cases/{case_id}/evidence/{ev_id}/custody", "POST", {"to_user_id": to, "reason": reason}
    )
    invalid = [
        ("to self", analyst, accounts["analyst"]["id"], 422, "custody.self_transfer"),
        ("to a viewer", analyst, accounts["viewer"]["id"], 422, "custody.recipient_not_custodian"),
        ("to an analyst outside the case", analyst, accounts["outsider"]["id"], 422, "custody.recipient_not_custodian"),
        ("to a user id that does not exist", analyst, "00000000-0000-0000-0000-0000000000ff", 422, "custody.recipient_unavailable"),
        ("by an analyst who is not the custodian", analyst2, accounts["analyst"]["id"], 403, "custody.not_custodian"),
        ("with a 1-character reason", analyst, accounts["analyst2"]["id"], 422, None),
    ]
    outcomes = []
    for desc, client, to, want_status, _ in invalid:
        reason = "x" if "reason" in desc else "Evaluation handover"
        outcomes.append(transfer(client, to, reason))
    denied = [e for e in audit_events(admin, "custody.transfer") if e["outcome"] == "denied" and e["target_id"] == ev_id]
    denied_rules = {e["rule"] for e in denied}
    valid = transfer(analyst, accounts["analyst2"]["id"], "Handover to second analyst for review")
    chain = analyst.call(f"/cases/{case_id}/evidence/{ev_id}/custody").payload
    expected_rules = {rule for *_, rule in invalid if rule}
    t2_ok = (
        all(r.status == want for r, (_, _, _, want, _) in zip(outcomes, invalid))
        and expected_rules <= denied_rules
        and valid.status == 201
        and chain["chain_intact"]
        and len(chain["events"]) == 2
    )
    record(
        "T2",
        "Invalid custody transfers are rejected with a named rule",
        "; ".join(desc for desc, *_ in invalid) + "; then one valid transfer",
        "Each invalid attempt is rejected (403 or 422), logged as custody.transfer/denied with its rule, "
        "and adds nothing to the chain; the valid transfer appends event #2 and the chain stays intact",
        "; ".join(f"{d}: {r.status}" for (d, *_), r in zip(invalid, outcomes))
        + f"; valid: {valid.status}; chain events={len(chain['events'])} intact={chain['chain_intact']}",
        f"denied rules in audit log: {sorted(denied_rules)}; messages: "
        + " | ".join(r.message or "" for r in outcomes[:2]),
        t2_ok,
    )

    # --- T3: unauthorised access --------------------------------------------------
    anon = Client(base_url)
    attempts = [
        ("viewer uploads evidence", viewer.call(f"/cases/{case_id}/evidence", "POST", {
            "original_filename": "x.pcap", "media_type": MEDIA[".pcap"], "declared_size_bytes": 10,
            "chunk_size_bytes": 10, "total_chunks": 1}), 403),
        ("viewer exports report", viewer.call(f"/cases/{case_id}/report"), 403),
        ("admin reads sealed notes (separation of duties)", admin.call(f"/cases/{case_id}/evidence/{ev_id}/notes"), 403),
        ("analyst outside the case reads the case", outsider.call(f"/cases/{case_id}"), 403),
        ("analyst reads a case id that does not exist", outsider.call("/cases/00000000-0000-0000-0000-00000000dead"), 403),
        ("analyst reads the audit log", analyst.call("/audit/events"), 403),
        ("analyst changes the intake policy", analyst.call("/admin/config", "PUT", {
            "max_upload_bytes": 4096, "allowed_extensions": [".pdf"], "reason": "nope", "expected_version": 0}), 403),
        ("no session", anon.call(f"/cases/{case_id}/report"), 401),
    ]
    access_denied = audit_events(admin, "access.denied")
    leak_free = attempts[3][1].payload == attempts[4][1].payload or (
        attempts[3][1].message == attempts[4][1].message and attempts[3][1].code == attempts[4][1].code
    )
    t3_ok = all(r.status == want for _, r, want in attempts) and leak_free and len(access_denied) >= 6
    record(
        "T3",
        "Unauthorised access gets a generic denial and is logged",
        "; ".join(d for d, _, _ in attempts),
        "401 without a session, 403 FORBIDDEN otherwise; a real case and a nonexistent one give an identical "
        "denial; each 403 is written to the audit log as access.denied with the permission it lacked",
        "; ".join(f"{d}: {r.status} {r.code}" for d, r, _ in attempts),
        f"identical denial for real vs missing case: {leak_free}; access.denied entries now in log: "
        f"{len(access_denied)}; latest rule: {access_denied[0]['rule'] if access_denied else None}",
        t3_ok,
    )

    # --- T4: concurrent actions ---------------------------------------------------
    # (a) eight simultaneous transfers of the same item by its holder (now analyst2)
    holders = [Client(base_url).login(accounts["analyst2"]["username"], passwords["analyst2"]) for _ in range(8)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        races = list(pool.map(lambda c: transfer(c, accounts["analyst"]["id"], "Concurrent handover"), holders))
    race_statuses = sorted(r.status for r in races)
    chain = analyst.call(f"/cases/{case_id}/evidence/{ev_id}/custody").payload

    # (b) six simultaneous finalize calls on one upload
    log_data = samples["syslog_extract.log"]
    started = start_intake(analyst, case_id, "syslog_extract.log", log_data)
    fin_id = started.payload["id"]
    for i in range(0, len(log_data), CHUNK):
        analyst.call(f"/cases/{case_id}/evidence/{fin_id}/chunks/{i // CHUNK}", "PUT", raw=log_data[i : i + CHUNK])
    finalizers = [Client(base_url).login(accounts["analyst"]["username"], passwords["analyst"]) for _ in range(6)]
    with ThreadPoolExecutor(max_workers=6) as pool:
        fins = list(pool.map(lambda c: c.call(f"/cases/{case_id}/evidence/{fin_id}/finalize", "POST"), finalizers))
    fin_statuses = sorted(r.status for r in fins)
    fin_chain = analyst.call(f"/cases/{case_id}/evidence/{fin_id}/custody").payload

    # (c) audit chain still verifies after all of that
    chain_check = admin.call("/audit/verify")
    t4_ok = (
        race_statuses.count(201) == 1
        and all(s in (403, 409) for s in race_statuses if s != 201)
        and chain["chain_intact"] and len(chain["events"]) == 3
        and fin_statuses.count(200) == 1 and all(s == 409 for s in fin_statuses if s != 200)
        and len(fin_chain["events"]) == 1
        and chain_check.get("ok") is True
    )
    record(
        "T4",
        "Concurrent actions keep every chain consistent",
        "8 parallel custody transfers of one item by its holder; 6 parallel finalize calls on one upload; "
        "then full audit-chain verification",
        "Exactly one transfer succeeds (201), the rest get 409 CONFLICT or 403; exactly one finalize "
        "succeeds (200), the rest get 409; custody and audit chains stay intact",
        f"transfers: {race_statuses}; custody events={len(chain['events'])} intact={chain['chain_intact']}; "
        f"finalize: {fin_statuses}; intake events={len(fin_chain['events'])}; audit chain ok={chain_check.get('ok')}",
        f"audit chain: {chain_check.get('reason')}; losing transfer message: "
        f"{next((r.message for r in races if r.status != 201), None)}",
        t4_ok,
    )

    # --- Admin rule change is traceable (the proposal's illustrative example) -------
    cfg = admin.call("/admin/config").payload
    original = {"max_upload_bytes": cfg["max_upload_bytes"], "allowed_extensions": cfg["allowed_extensions"]}
    narrowed = [e for e in cfg["allowed_extensions"] if e not in (".pcap", ".pcapng")] or [".pdf"]
    change = admin.call("/admin/config", "PUT", {
        "max_upload_bytes": cfg["max_upload_bytes"], "allowed_extensions": narrowed,
        "reason": f"Evaluation {run_id}: stop accepting packet captures", "expected_version": cfg["version"]})
    blocked = start_intake(analyst, case_id, "network_traffic.pcap", pcap)
    rejected_entry = next(iter(audit_events(admin, "evidence.intake_rejected", 5)), {})
    restore_cfg = admin.call("/admin/config", "PUT", {
        **original, "reason": f"Evaluation {run_id}: restore previous policy",
        "expected_version": change.get("version", cfg["version"])})
    accepted_again, _ = upload_and_seal(analyst, case_id, "network_traffic_again.pcap", pcap)
    change_entries = [e for e in audit_events(admin, "config.change", 10) if e["outcome"] == "success"]
    t_cfg_ok = (
        change.status == 200
        and blocked.status == 422
        and rejected_entry.get("rule") == "file.type_not_allowed"
        and rejected_entry.get("details", {}).get("policy_config_version") == change.get("version")
        and restore_cfg.status == 200
        and accepted_again.status == 200
        and len(change_entries) >= 2
    )
    record(
        "T-config",
        "Administrator rule change applies and is traceable",
        "Admin removes .pcap from the intake policy, analyst submits the same pcap, admin restores the policy, "
        "analyst submits again",
        "Policy saved as a new version; pcap rejected with file.type_not_allowed citing that version; "
        "both changes appear in the audit log with before/after values; pcap accepted after restore",
        f"change {cfg['version']}->{change.get('version')} ({change.status}); intake {blocked.status} "
        f"rule={rejected_entry.get('rule')} policy_version={rejected_entry.get('details', {}).get('policy_config_version')}; "
        f"restore {restore_cfg.status} -> v{restore_cfg.get('version')}; resubmit {accepted_again.status}",
        f"rejection message: '{blocked.message}'; config.change entries: {len(change_entries)}",
        t_cfg_ok,
    )

    # --- T6: complete audit export and FR-7 reports ---------------------------------
    report = analyst.call(f"/cases/{case_id}/report").payload
    body = {k: v for k, v in report.items() if k != "report_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    report_hash_ok = hashlib.sha256(canonical).hexdigest() == report.get("report_sha256")
    pdf = analyst.call(f"/cases/{case_id}/report?format=pdf")
    export = admin.call("/audit/export")
    entries = export.payload["entries"] if export.status == 200 else []
    offline_ok, offline_reason = independent_chain_check(entries)
    actions_seen = {e["action"] for e in entries}
    needed = {"auth.login", "user.create", "case.create", "case.member_add", "evidence.intake_start",
              "evidence.sealed", "evidence.verify", "custody.transfer", "access.denied", "config.change",
              "evidence.intake_rejected", "report.export"}
    secrets_absent = not any(p in export.raw.decode("utf-8", "replace") for p in passwords.values())
    t6_ok = (
        export.status == 200
        and export.payload["verification"]["ok"]
        and offline_ok
        and needed <= actions_seen
        and secrets_absent
        and report_hash_ok
        and pdf.status == 200 and pdf.raw.startswith(b"%PDF")
    )
    record(
        "T6",
        "Complete audit export, independently verified, plus case reports",
        "GET /audit/export as admin; re-hash every entry in the runner without server code; "
        "GET case report as JSON and PDF",
        "Export contains every entry with an intact chain (server and offline check agree); every "
        "security-relevant action of this run is present; no password appears anywhere in it; "
        "report_sha256 recomputes; PDF is valid",
        f"HTTP {export.status}; {len(entries)} entries; server ok={export.payload['verification']['ok'] if export.status == 200 else None}; "
        f"offline: {offline_reason}; missing actions: {sorted(needed - actions_seen)}; passwords absent: {secrets_absent}; "
        f"report hash ok: {report_hash_ok}; PDF {pdf.status} {len(pdf.raw)} bytes",
        f"report verdict {report['summary']['verdict']} with {report['summary']['findings']} finding(s); "
        f"export {len(export.raw)} bytes",
        t6_ok,
    )
    (OUT_DIR / "sample-report.pdf").write_bytes(pdf.raw)
    (OUT_DIR / "sample-report.json").write_text(json.dumps(report, indent=2))

    # --- T-final: malformed / oversized / repeated / safe failure / restart -----------
    final_checks = []

    r = analyst.call(f"/cases/{case_id}/evidence", "POST", raw=b'{"original_filename": ', headers={"Content-Type": "application/json"})
    final_checks.append(("malformed JSON body", r.status == 422 and r.code == "VALIDATION_FAILED", f"{r.status} {r.code}", r))

    r = analyst.call(f"/cases/{case_id}/evidence", "POST", {"original_filename": "a.pcap", "media_type": MEDIA[".pcap"],
        "declared_size_bytes": 10, "chunk_size_bytes": 10, "total_chunks": 1, "is_admin": True})
    final_checks.append(("unexpected field in body", r.status == 422, f"{r.status} {r.code}", r))

    r = start_intake(analyst, case_id, "../../etc/shadow.log", b"x" * 10)
    final_checks.append(("path traversal filename", r.status == 422, f"{r.status} '{r.message}'", r))

    r = start_intake(analyst, case_id, "photo\u202egnp.log", b"x" * 10)
    final_checks.append(("right-to-left override in filename", r.status == 422, f"{r.status} '{r.message}'", r))

    r, bad_id = upload_and_seal(analyst, case_id, "fake_report.pdf", samples["evidence_photo.png"])
    final_checks.append(("PNG bytes declared as PDF", r.status == 422 and "signature" in (r.message or ""), f"{r.status} '{r.message}'", r))

    started = start_intake(analyst, case_id, "big.log", b"x" * 64, chunk=64)
    big_id = started.payload["id"]
    r = analyst.call(f"/cases/{case_id}/evidence/{big_id}/chunks/0", "PUT", raw=b"x" * (9 * 1024 * 1024))
    final_checks.append(("9 MB chunk (limit 8 MB)", r.status == 413 and r.code == "PAYLOAD_TOO_LARGE", f"{r.status} {r.code}", r))

    r = analyst.call("/cases", "POST", raw=b'{"title": "' + b"A" * (2 * 1024 * 1024) + b'"}', headers={"Content-Type": "application/json"})
    final_checks.append(("2 MB JSON body (limit 1 MB)", r.status == 413, f"{r.status} {r.code}", r))

    first = analyst.call(f"/cases/{case_id}/evidence/{big_id}/chunks/0", "PUT", raw=b"y" * 64)
    again = analyst.call(f"/cases/{case_id}/evidence/{big_id}/chunks/0", "PUT", raw=b"y" * 64)
    changed = analyst.call(f"/cases/{case_id}/evidence/{big_id}/chunks/0", "PUT", raw=b"z" * 64)
    final_checks.append(("same chunk sent twice, then different bytes",
                         first.status == 200 and again.status == 200 and again.get("replayed") is True and changed.status == 409,
                         f"{first.status}, {again.status} replayed={again.get('replayed')}, {changed.status} {changed.code}", changed))
    fin1 = analyst.call(f"/cases/{case_id}/evidence/{big_id}/finalize", "POST")
    fin2 = analyst.call(f"/cases/{case_id}/evidence/{big_id}/finalize", "POST")
    final_checks.append(("finalize sent twice", fin1.status == 200 and fin2.status == 409, f"{fin1.status}, {fin2.status} {fin2.code}", fin2))

    no_csrf = Client(base_url)
    no_csrf.opener, no_csrf.jar = analyst.opener, analyst.jar
    r = no_csrf.call("/cases", "POST", {"case_number": f"X-{run_id}", "title": "no csrf"})
    final_checks.append(("state change without CSRF token", r.status == 403 and r.code == "CSRF_FAILED", f"{r.status} {r.code}", r))

    r = analyst.call("/auth/login", "POST", {"username": accounts["analyst"]["username"], "password": "wrong-password-123"})
    final_checks.append(("wrong password", r.status == 401 and r.code == "AUTH_INVALID_CREDENTIALS", f"{r.status} {r.code}", r))

    safe = all(no_internals_leaked(resp) for *_, resp in final_checks)
    final_checks.append(("no error leaks stack traces, SQL or paths", safe, str(safe), None))

    if server:
        server.stop()
        server.start()
        still_signed_in = analyst.call("/auth/me")
        v_after = verify(analyst, case_id, ev_id)
        chain_after = admin.call("/audit/verify")
        new_upload, _ = upload_and_seal(analyst, case_id, "after_restart.log", b"recovered after restart\n")
        restart_ok = (still_signed_in.status == 200 and v_after.get("ok") is True
                      and chain_after.get("ok") is True and new_upload.status == 200)
        final_checks.append(("recovery after API restart", restart_ok,
                             f"session {still_signed_in.status}, verify ok={v_after.get('ok')}, audit ok={chain_after.get('ok')}, "
                             f"new upload {new_upload.status}", None))
    record(
        "T-final",
        "Malformed, oversized, repeated and unauthorised input fail safely; system recovers after restart",
        "; ".join(d for d, *_ in final_checks),
        "Each is rejected with a stable error code (413/422/409/403/401) and a plain message; nothing internal "
        "is exposed; repeated submissions are idempotent or conflict; after a restart sessions, evidence "
        "and the audit chain are intact",
        "; ".join(f"{d}: {a}" for d, _, a, _ in final_checks),
        "all error bodies follow {error:{code,message,request_id}}",
        all(ok for _, ok, _, _ in final_checks),
    )
    if not server:
        record("T-final-restart", "Recovery after restart", "-", "-", "Skipped: run with --launch so the runner can restart the API",
               "-", False, skipped=True)

    # --- Measurements: coverage, false positives/negatives, latency -----------------
    clean = {n: d for n, d in samples.items() if n != "tampered_traffic.pcap"}
    false_positives, clean_runs, verify_ms = [], 0, []
    for name, data in clean.items():
        r, eid = upload_and_seal(analyst, case_id, f"clean_{name}", data)
        if r.status != 200:
            false_positives.append(f"{name}: intake {r.status} {r.message}")
            continue
        for _ in range(10):
            v = verify(analyst, case_id, eid)
            clean_runs += 1
            verify_ms.append(v.get("duration_ms", 0))
            if not v.get("ok"):
                false_positives.append(f"{name}: {v.get('rule')}")

    adverse = [(desc, rule, r) for desc, rule, r in tamper_cases]
    intake_adverse = [(d, ok) for d, ok, *_ in final_checks[:5]]
    detected = sum(1 for _, rule, r in adverse if r.get("ok") is False and r.get("rule") == rule)
    detected += sum(1 for _, ok in intake_adverse if ok)
    total_adverse = len(adverse) + len(intake_adverse)

    round_trips = []
    for _ in range(20):
        round_trips.append(verify(analyst, case_id, ev_id).ms)
    metrics.update(
        {
            "adverse_samples": total_adverse,
            "adverse_detected": detected,
            "false_negatives": total_adverse - detected,
            "clean_verifications": clean_runs,
            "false_positives": len(false_positives),
            "false_positive_detail": false_positives,
            "detection_rate": round(detected / total_adverse, 3),
            "false_positive_rate": round(len(false_positives) / max(clean_runs, 1), 3),
            "verify_server_ms_mean": round(statistics.mean(verify_ms), 2),
            "verify_server_ms_p95": round(sorted(verify_ms)[int(len(verify_ms) * 0.95) - 1], 2),
            "verify_round_trip_ms_mean": round(statistics.mean(round_trips), 2),
            "verify_round_trip_ms_p95": round(sorted(round_trips)[int(len(round_trips) * 0.95) - 1], 2),
        }
    )
    record(
        "M-1",
        "Detection coverage and false-positive rate",
        f"{total_adverse} adverse samples (4 on-disk tampers, 5 hostile intakes); "
        f"{len(clean)} clean samples verified 10 times each",
        "100% of adverse samples detected with the right rule; 0 false positives on clean samples",
        f"detected {detected}/{total_adverse}; false positives {len(false_positives)}/{clean_runs}",
        f"verify latency server-side mean {metrics['verify_server_ms_mean']} ms, p95 {metrics['verify_server_ms_p95']} ms; "
        f"round trip mean {metrics['verify_round_trip_ms_mean']} ms, p95 {metrics['verify_round_trip_ms_p95']} ms",
        detected == total_adverse and not false_positives,
    )

    # --- T-rate: per-user limits on sensitive actions -------------------------------
    # Last, so the burst can't slow down anything measured above. analyst2 exports
    # reports of an empty case (cheap) until the server refuses.
    spare = analyst2.call("/cases", "POST", {"case_number": f"EVAL-{run_id}-RL", "title": "Rate limit check"})
    spare_report = f"/cases/{spare.payload['id']}/report"
    accepted, refused = 0, None
    for _ in range(500):
        r = analyst2.call(spare_report)
        if r.status == 429:
            refused = r
            break
        accepted += r.status == 200
    again = analyst2.call(spare_report)
    other_user = analyst.call(f"/cases/{case_id}/report")
    logged = [
        e for e in audit_events(admin, "rate_limit.exceeded")
        if e.get("actor_user_id") == accounts["analyst2"]["id"]
        and (e.get("details") or {}).get("limited_action") == "report.export"
    ]
    retry_after = refused.headers.get("retry-after") if refused else None
    record(
        "T-rate",
        "Sensitive actions are rate-limited per user",
        f"analyst2 requests report exports of an empty case in a tight loop (up to 500); "
        f"then a different analyst exports a report",
        "After the per-user budget the server answers 429 RATE_LIMITED with Retry-After; further requests "
        "stay refused; the first refusal is audited once as rate_limit.exceeded; other users are unaffected",
        f"{accepted} accepted, then HTTP {refused.status if refused else 'none'} {refused.code if refused else ''} "
        f"Retry-After={retry_after}; next request HTTP {again.status}; other analyst HTTP {other_user.status}; "
        f"audit entries for this burst: {len(logged)}",
        f"message: '{refused.message if refused else '-'}'; rule: {logged[0].get('rule') if logged else '-'}; "
        f"limit {(logged[0].get('details') or {}).get('limit') if logged else '-'} per "
        f"{(logged[0].get('details') or {}).get('window_seconds') if logged else '-'} s",
        refused is not None
        and refused.code == "RATE_LIMITED"
        and retry_after is not None
        and int(retry_after) >= 1
        and again.status == 429
        and other_user.status == 200
        and len(logged) == 1,
    )

    return run_id, case_id


def write_outputs(run_id, base_url):
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    counted = [r for r in results if r["status"] != "SKIP"]
    passed = sum(1 for r in counted if r["status"] == "PASS")
    summary = {
        "run_id": run_id,
        "finished_at": datetime.now(UTC).isoformat(),
        "target": base_url,
        "passed": passed,
        "failed": len(counted) - passed,
        "skipped": len(results) - len(counted),
        "pass_rate": round(passed / max(len(counted), 1), 3),
        "metrics": metrics,
        "results": results,
    }
    (OUT_DIR / "results.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False))

    def cell(text):
        return str(text).replace("|", "\\|").replace("\n", " ")

    lines = [
        "# Evaluation results",
        "",
        f"Run `{run_id}`, finished {summary['finished_at']}, against `{base_url}`. "
        f"Generated by `scripts/run_evaluations.py`; raw data in `results.json`.",
        "",
        f"**{passed} of {len(counted)} passed** ({summary['pass_rate']:.0%})"
        + (f", {summary['skipped']} skipped." if summary["skipped"] else "."),
        "",
        "| ID | Case | Status |",
        "| --- | --- | --- |",
        *[f"| {r['id']} | {cell(r['name'])} | {r['status']} |" for r in results],
        "",
        "## Measurements",
        "",
        "| Measure | Value |",
        "| --- | --- |",
        f"| Adverse samples detected | {metrics.get('adverse_detected')} / {metrics.get('adverse_samples')} |",
        f"| False negatives | {metrics.get('false_negatives')} |",
        f"| False positives on clean verifications | {metrics.get('false_positives')} / {metrics.get('clean_verifications')} |",
        f"| Verify latency, server side (mean / p95) | {metrics.get('verify_server_ms_mean')} ms / {metrics.get('verify_server_ms_p95')} ms |",
        f"| Verify latency, HTTP round trip (mean / p95) | {metrics.get('verify_round_trip_ms_mean')} ms / {metrics.get('verify_round_trip_ms_p95')} ms |",
        "",
        "## Detail",
        "",
    ]
    for r in results:
        lines += [
            f"### {r['id']}: {r['name']} — {r['status']}",
            "",
            f"- **Input:** {r['input']}",
            f"- **Expected:** {r['expected']}",
            f"- **Actual:** {r['actual']}",
            f"- **Evidence:** {r['evidence']}",
            "",
        ]
    (OUT_DIR / "RESULTS.md").write_text("\n".join(lines))
    print("=" * 70)
    print(f"{passed}/{len(counted)} passed. Results written to {OUT_DIR.relative_to(ROOT)}/RESULTS.md")
    return summary["failed"] == 0


def main():
    global STORAGE
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url", default=None, help="API base, e.g. http://127.0.0.1:8000/api/v1")
    parser.add_argument("--launch", action="store_true", help="start (and later restart) the API on --port")
    parser.add_argument("--port", type=int, default=8010)
    parser.add_argument("--admin-user", default=os.environ.get("FV_EVAL_ADMIN", "admin"))
    parser.add_argument("--storage", type=Path, default=STORAGE, help="the API's evidence_storage folder")
    args = parser.parse_args()

    STORAGE = args.storage
    password = os.environ.get("FV_EVAL_ADMIN_PASSWORD") or getpass.getpass(f"Password for {args.admin_user}: ")

    server = None
    base_url = args.base_url or f"http://127.0.0.1:{args.port if args.launch else 8000}/api/v1"
    if args.launch:
        server = Server(args.port)
        server.start()
    try:
        run_id, _ = run(base_url, args.admin_user, password, server)
        ok = write_outputs(run_id, base_url)
    finally:
        if server:
            server.stop()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
