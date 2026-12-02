"""Verification and case report export: JSON, HTML or PDF (FR-7).

Every export re-verifies each item from storage (file hash, chunk hashes, manifest)
and re-walks its custody and sealed-note chains, so the verdict is computed at
export time rather than copied from an earlier result. Sealed note *contents* are
never included: the report carries their count and chain status only.
"""

from datetime import UTC, datetime
from html import escape
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Request, Response

from app.api.deps import Principal, RepositoryDep, require_case_permission
from app.api.routes.evidence import run_verification
from security_engine.assessment import assess
from app.core.errors import ApiError, ErrorCode
from app.repositories.base import Repository
from app.services import audit
from app.services.pdf import PdfDocument
from security_engine import ENGINE_VERSION
from security_engine.canonical import canonical_json
from security_engine.custody import verify_custody_chain
from security_engine.hashing import sha256_bytes
from security_engine.notes import verify_notes_chain
from security_engine.policy import POLICY_VERSION, Permission as P

router = APIRouter(tags=["reports"])


def _usernames(repository: Repository) -> Any:
    cache: dict[UUID, str] = {}

    def lookup(user_id: UUID | None) -> str | None:
        if user_id is None:
            return None
        if user_id not in cache:
            user = repository.get_user_by_id(user_id)
            cache[user_id] = user.username if user else "unknown"
        return cache[user_id]

    return lookup


def build_report(
    repository: Repository, case_id: UUID, principal: Principal, request: Request
) -> dict[str, Any]:
    case = repository.get_case(case_id)
    if not case:
        # Only reachable by an admin (members always have a case); logged like any refusal.
        raise audit.reject(
            repository, request, principal,
            action="report.export", rule="case.not_found", message="Case not found.",
            status=404, code=ErrorCode.NOT_FOUND, target_type="case", target_id=str(case_id),
        )

    username = _usernames(repository)
    items = []
    findings = []

    for ev in repository.list_evidence_for_case(case_id):
        custody_events = repository.list_custody_events(ev.id)
        custody_check, _ = verify_custody_chain(
            [
                {
                    "sequence_no": e.sequence_no,
                    "evidence_id": e.evidence_id,
                    "event_type": e.event_type,
                    "from_user_id": e.from_user_id,
                    "to_user_id": e.to_user_id,
                    "reason": e.reason,
                    "evidence_sha256": e.evidence_sha256,
                    "previous_hash": e.previous_hash,
                    "event_hash": e.event_hash,
                    "occurred_at": e.occurred_at,
                }
                for e in custody_events
            ]
        )
        notes = repository.list_sealed_notes(ev.id)
        notes_check, _ = verify_notes_chain(
            [
                {
                    "sequence_no": n.sequence_no,
                    "evidence_id": n.evidence_id,
                    "author_id": n.author_id,
                    "content": n.content,
                    "note_sha256": n.note_sha256,
                    "previous_hash": n.previous_hash,
                    "seal_hash": n.seal_hash,
                    "created_at": n.created_at,
                }
                for n in notes
            ]
        )

        if ev.status == "sealed":
            verification = run_verification(repository, ev)
            integrity = {
                "ok": verification.ok,
                "rule": verification.decisive.rule,
                "reason": verification.decisive.reason,
                "calculated_sha256": verification.calculated_sha256,
                "checks": [
                    {"ok": c.ok, "rule": c.rule, "reason": c.reason} for c in verification.checks
                ],
                "duration_ms": verification.duration_ms,
            }
        else:
            integrity = {
                "ok": None,
                "rule": ev.rejection_rule or "evidence.not_sealed",
                "reason": ev.rejection_reason or f"Evidence is {ev.status}; nothing to verify.",
                "calculated_sha256": None,
                "checks": [],
                "duration_ms": 0,
            }

        for label, check in (
            ("integrity", integrity),
            ("custody", {"ok": custody_check.ok, "rule": custody_check.rule, "reason": custody_check.reason}),
            ("sealed_notes", {"ok": notes_check.ok, "rule": notes_check.rule, "reason": notes_check.reason}),
        ):
            if check["ok"] is False:
                finding_assessment = assess(check["rule"])
                findings.append(
                    {
                        "evidence_id": str(ev.id),
                        "filename": ev.original_filename,
                        "area": label,
                        "rule": check["rule"],
                        "reason": check["reason"],
                        "severity": finding_assessment.severity.value,
                        "recommended_action": finding_assessment.recommended_action,
                    }
                )

        items.append(
            {
                "id": str(ev.id),
                "filename": ev.original_filename,
                "media_type": ev.media_type,
                "size_bytes": ev.declared_size_bytes,
                "status": ev.status,
                "sha256": ev.sha256,
                "sealed_at": ev.sealed_at.isoformat() if ev.sealed_at else None,
                "current_custodian": username(ev.current_custodian_id),
                "integrity": integrity,
                "custody_chain": {
                    "intact": custody_check.ok,
                    "rule": custody_check.rule,
                    "reason": custody_check.reason,
                    "events": [
                        {
                            "sequence_no": e.sequence_no,
                            "event_type": e.event_type,
                            "from": username(e.from_user_id),
                            "to": username(e.to_user_id),
                            "reason": e.reason,
                            "occurred_at": e.occurred_at.isoformat(),
                            "event_hash": e.event_hash,
                        }
                        for e in custody_events
                    ],
                },
                "sealed_notes": {
                    "count": len(notes),
                    "intact": notes_check.ok,
                    "rule": notes_check.rule,
                    "last_seal_hash": notes[-1].seal_hash if notes else None,
                },
            }
        )

    sealed = [i for i in items if i["status"] == "sealed"]
    verdict = "INTEGRITY_COMPROMISED" if findings else (
        "VERIFIED_AUTHENTIC" if sealed else "NO_SEALED_EVIDENCE"
    )
    report: dict[str, Any] = {
        "report_id": uuid4().hex,
        "engine_version": ENGINE_VERSION,
        "policy_version": POLICY_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "exported_by": {"username": principal.username, "role": principal.role},
        "case": {
            "id": str(case.id),
            "case_number": case.case_number,
            "title": case.title,
            "status": case.status,
            "created_at": case.created_at.isoformat(),
            "members": [
                {"username": m.username, "role": m.role}
                for m in repository.list_case_members(case_id)
            ],
        },
        "summary": {
            "total_items": len(items),
            "sealed_items": len(sealed),
            "rejected_items": sum(1 for i in items if i["status"] == "rejected"),
            "findings": len(findings),
            "verdict": verdict,
            "recommended_action": (
                "Do not rely on the flagged items. Quarantine them and investigate the findings below."
                if findings
                else "No action needed. All sealed evidence matches its intake records."
            ),
        },
        "findings": findings,
        "evidence_items": items,
    }
    # Hash of everything above, so a recipient can tell if the JSON was edited.
    report["report_sha256"] = sha256_bytes(canonical_json(report))
    return report


@router.get("/cases/{case_id}/report")
def export_report(
    case_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.REPORT_EXPORT, rate_limit="report.export"))],
    repository: RepositoryDep,
    format: Annotated[Literal["json", "html", "pdf"], Query()] = "json",
) -> Any:
    report = build_report(repository, case_id, principal, request)

    audit.record(
        repository,
        request,
        action="report.export",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="case",
        target_id=str(case_id),
        rule="report.verdict." + report["summary"]["verdict"].lower(),
        details={
            "format": format,
            "verdict": report["summary"]["verdict"],
            "findings": report["summary"]["findings"],
            "report_id": report["report_id"],
            "report_sha256": report["report_sha256"],
        },
    )

    stem = f"forensicvault-{report['case']['case_number']}-{report['report_id'][:8]}"
    if format == "html":
        # Overrides the API's default-src 'none' just enough for the inline stylesheet.
        # Scripts stay blocked, so even an unescaped value could not run.
        return Response(
            content=render_html(report),
            media_type="text/html",
            headers={
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
            },
        )
    if format == "pdf":
        return Response(
            content=render_pdf(report),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{stem}.pdf"'},
        )
    return report


def _status_text(ok: bool | None) -> str:
    return "N/A" if ok is None else ("PASS" if ok else "FAIL")


def render_html(report: dict[str, Any]) -> str:
    e = escape  # every value from the database goes through this
    s = report["summary"]
    ok = s["verdict"] != "INTEGRITY_COMPROMISED"
    rows = "".join(
        f"""<tr>
            <td>{e(i["filename"])}</td><td>{e(i["media_type"])}</td><td>{i["size_bytes"]} B</td>
            <td>{e(i["status"])}</td>
            <td class="hash">{e(i["sha256"] or "-")}</td>
            <td><span class="badge {'pass' if i['integrity']['ok'] else 'fail' if i['integrity']['ok'] is False else ''}">{_status_text(i["integrity"]["ok"])}</span><br><small>{e(i["integrity"]["rule"])}</small></td>
            <td><span class="badge {'pass' if i['custody_chain']['intact'] else 'fail'}">{_status_text(i['custody_chain']['intact'])}</span> ({len(i['custody_chain']['events'])})</td>
            <td><span class="badge {'pass' if i['sealed_notes']['intact'] else 'fail'}">{_status_text(i['sealed_notes']['intact'])}</span> ({i['sealed_notes']['count']})</td>
        </tr>"""
        for i in report["evidence_items"]
    )
    findings = "".join(
        f"<li><strong>{e(f['filename'])}</strong> &mdash; {e(f['area'])}: "
        f"<strong>{e(f['severity'].upper())}</strong> <code>{e(f['rule'])}</code> {e(f['reason'])}"
        f"<br/>Recommended action: {e(f['recommended_action'])}</li>"
        for f in report["findings"]
    ) or "<li>None.</li>"
    custody = "".join(
        f"<h3>{e(i['filename'])}</h3><table><tr><th>#</th><th>Type</th><th>From</th><th>To</th>"
        f"<th>When</th><th>Reason</th><th>Event hash</th></tr>"
        + "".join(
            f"<tr><td>{ev['sequence_no']}</td><td>{e(ev['event_type'])}</td><td>{e(ev['from'] or '-')}</td>"
            f"<td>{e(ev['to'] or '-')}</td><td>{e(ev['occurred_at'])}</td><td>{e(ev['reason'])}</td>"
            f"<td class='hash'>{e(ev['event_hash'])}</td></tr>"
            for ev in i["custody_chain"]["events"]
        )
        + "</table>"
        for i in report["evidence_items"]
        if i["custody_chain"]["events"]
    )
    c = report["case"]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"/>
<title>Forensic Report - {e(c["case_number"])}</title>
<style>
 body {{ font-family: -apple-system, 'Segoe UI', Roboto, sans-serif; margin: 40px; color: #111; line-height: 1.5; }}
 h1, h2 {{ border-bottom: 1px solid #ddd; padding-bottom: 6px; }}
 .badge {{ padding: 2px 6px; border-radius: 4px; font-weight: 600; font-size: 12px; background: #eee; }}
 .pass {{ background: #def7ec; color: #03543f; }} .fail {{ background: #fde8e8; color: #9b1c1c; }}
 table {{ width: 100%; border-collapse: collapse; margin: 12px 0 24px; }}
 th, td {{ border: 1px solid #e5e7eb; padding: 6px 8px; text-align: left; font-size: 13px; vertical-align: top; }}
 th {{ background: #f9fafb; }} .hash {{ font-family: monospace; font-size: 11px; word-break: break-all; }}
</style>
</head>
<body>
<h1>Chain-of-Custody Verification Report</h1>
<p><strong>Case:</strong> {e(c["case_number"])} &mdash; {e(c["title"])} ({e(c["status"])})</p>
<p><strong>Verdict:</strong> <span class="badge {'pass' if ok else 'fail'}">{e(s["verdict"])}</span>
 &nbsp; {s["sealed_items"]} sealed, {s["rejected_items"]} rejected, {s["findings"]} finding(s)</p>
<p><strong>Recommended action:</strong> {e(s["recommended_action"])}</p>
<p><strong>Exported by:</strong> {e(report["exported_by"]["username"])} ({e(report["exported_by"]["role"])}) at {e(report["generated_at"])}<br>
<strong>Engine:</strong> {e(report["engine_version"])} &nbsp; <strong>Policy:</strong> {e(report["policy_version"])}<br>
<strong>Report ID:</strong> {e(report["report_id"])}<br>
<strong>Report SHA-256:</strong> <span class="hash">{e(report["report_sha256"])}</span></p>
<h2>Findings</h2><ul>{findings}</ul>
<h2>Evidence</h2>
<table><tr><th>File</th><th>Type</th><th>Size</th><th>Status</th><th>SHA-256</th><th>Integrity</th><th>Custody</th><th>Notes</th></tr>{rows}</table>
<h2>Custody history</h2>{custody or "<p>No custody events.</p>"}
<p><small>Sealed note contents are withheld from exports. The report SHA-256 covers the JSON form of this report.</small></p>
</body>
</html>"""


def render_pdf(report: dict[str, Any]) -> bytes:
    c, s = report["case"], report["summary"]
    doc = PdfDocument(title=f"ForensicVault report {c['case_number']}")
    doc.heading("Chain-of-Custody Verification Report", level=1)
    doc.text(f"Case: {c['case_number']} - {c['title']} ({c['status']})")
    doc.text(f"Verdict: {s['verdict']}", "bold")
    doc.text(
        f"{s['total_items']} item(s): {s['sealed_items']} sealed, {s['rejected_items']} rejected, "
        f"{s['findings']} finding(s)."
    )
    doc.text(f"Recommended action: {s['recommended_action']}")
    doc.text(
        f"Exported by {report['exported_by']['username']} ({report['exported_by']['role']}) "
        f"at {report['generated_at']}. Engine {report['engine_version']}, policy {report['policy_version']}."
    )
    doc.text(f"Report ID: {report['report_id']}")
    doc.text("Report SHA-256 (of the JSON form):", space_after=0)
    doc.text(report["report_sha256"], "mono")
    doc.rule()

    doc.heading("Findings")
    if not report["findings"]:
        doc.text("None.")
    for f in report["findings"]:
        doc.text(f"{f['filename']} - {f['area']}: {f['severity'].upper()} [{f['rule']}] {f['reason']}")
        doc.text(f"Recommended action: {f['recommended_action']}", space_after=4)

    doc.heading("Evidence")
    for i in report["evidence_items"]:
        doc.text(f"{i['filename']}  ({i['media_type']}, {i['size_bytes']} bytes, {i['status']})", "bold", 2)
        doc.text(f"Recorded SHA-256: {i['sha256'] or '-'}", "mono", 1)
        if i["integrity"]["calculated_sha256"]:
            doc.text(f"Current  SHA-256: {i['integrity']['calculated_sha256']}", "mono", 1)
        doc.text(
            f"Integrity: {_status_text(i['integrity']['ok'])} [{i['integrity']['rule']}] "
            f"{i['integrity']['reason']}",
            space_after=1,
        )
        for check in i["integrity"]["checks"]:
            doc.text(f"  - {_status_text(check['ok'])} {check['rule']}: {check['reason']}", space_after=0)
        doc.text(
            f"Custody chain: {_status_text(i['custody_chain']['intact'])} "
            f"({len(i['custody_chain']['events'])} events). Current custodian: {i['current_custodian']}.",
            space_after=1,
        )
        for ev in i["custody_chain"]["events"]:
            doc.text(
                f"  #{ev['sequence_no']} {ev['event_type']} {ev['from'] or '-'} -> {ev['to']} "
                f"at {ev['occurred_at']}: {ev['reason']}",
                space_after=0,
            )
        doc.text(
            f"Sealed notes: {_status_text(i['sealed_notes']['intact'])} ({i['sealed_notes']['count']} notes, contents withheld)."
        )
        doc.rule()
    return doc.render()
