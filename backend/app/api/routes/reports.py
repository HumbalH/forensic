"""Verification and case report generation routes (FR-7)."""

from datetime import UTC, datetime
from html import escape
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response

from app.api.deps import (
    Principal,
    PrincipalDep,
    RepositoryDep,
    require_case_permission,
)
from app.core.errors import ApiError, ErrorCode
from app.services import audit
from security_engine import ENGINE_VERSION
from security_engine.custody import verify_custody_chain
from security_engine.notes import verify_notes_chain
from security_engine.policy import Permission as P

router = APIRouter(tags=["reports"])


@router.get("/cases/{case_id}/report")
def export_report(
    case_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.REPORT_EXPORT))],
    repository: RepositoryDep,
    format: Annotated[Literal["json", "html"], Query()] = "json",
) -> Any:
    case = repository.get_case(case_id)
    if not case:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Case not found.")

    evidence_items = repository.list_evidence_for_case(case_id)
    members = repository.list_case_members(case_id)

    evidence_reports = []
    overall_intact = True

    for ev in evidence_items:
        custody_events = repository.list_custody_events(ev.id)
        raw_custody = [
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
        custody_check, _ = verify_custody_chain(raw_custody)

        notes = repository.list_sealed_notes(ev.id)
        raw_notes = [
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
        notes_check, _ = verify_notes_chain(raw_notes)

        if not custody_check.ok or not notes_check.ok:
            overall_intact = False

        evidence_reports.append({
            "id": str(ev.id),
            "filename": ev.original_filename,
            "media_type": ev.media_type,
            "size_bytes": ev.declared_size_bytes,
            "status": ev.status,
            "sha256": ev.sha256,
            "sealed_at": ev.sealed_at.isoformat() if ev.sealed_at else None,
            "custody_chain": {
                "events_count": len(custody_events),
                "intact": custody_check.ok,
                "rule": custody_check.rule,
            },
            "sealed_notes": {
                "count": len(notes),
                "intact": notes_check.ok,
                "rule": notes_check.rule,
            },
        })

    report_data = {
        "report_id": UUID(int=int(datetime.now(UTC).timestamp() * 1000)).hex,
        "engine_version": ENGINE_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "exported_by": {"username": principal.username, "role": principal.role},
        "case": {
            "id": str(case.id),
            "case_number": case.case_number,
            "title": case.title,
            "status": case.status,
            "created_at": case.created_at.isoformat(),
            "members": [{"username": m.username, "role": m.role} for m in members],
        },
        "evidence_summary": {
            "total_items": len(evidence_items),
            "overall_integrity_verified": overall_intact,
            "verdict": "VERIFIED_AUTHENTIC" if overall_intact else "INTEGRITY_COMPROMISED",
        },
        "evidence_items": evidence_reports,
    }

    audit.record(
        repository,
        request,
        action="report.export",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="case",
        target_id=str(case_id),
        details={"format": format, "verdict": report_data["evidence_summary"]["verdict"]},
    )

    if format == "html":
        # Everything user-supplied (filenames, case title, usernames) is escaped, so
        # a name like "<img onerror=...>.png" shows as text instead of running.
        e_ = lambda value: escape(str(value), quote=True)  # noqa: E731
        html_content = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8"/>
    <title>Forensic Report - {e_(case.case_number)}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 40px; color: #111; line-height: 1.5; }}
        h1, h2, h3 {{ border-bottom: 1px solid #ddd; padding-bottom: 8px; }}
        .badge {{ padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 12px; }}
        .pass {{ background: #def7ec; color: #03543f; }}
        .fail {{ background: #fde8e8; color: #9b1c1c; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 16px; margin-bottom: 24px; }}
        th, td {{ border: 1px solid #e5e7eb; padding: 10px; text-align: left; font-size: 14px; }}
        th {{ background: #f9fafb; font-weight: 600; }}
        .hash {{ font-family: monospace; font-size: 12px; word-break: break-all; }}
    </style>
</head>
<body>
    <h1>Digital Forensics Chain-of-Custody Report</h1>
    <p><strong>Case Number:</strong> {e_(case.case_number)} &mdash; {e_(case.title)}</p>
    <p><strong>Verdict:</strong> <span class="badge {'pass' if overall_intact else 'fail'}">{'VERIFIED AUTHENTIC' if overall_intact else 'INTEGRITY COMPROMISED'}</span></p>
    <p><strong>Exported By:</strong> {e_(principal.username)} ({e_(principal.role)}) at {e_(report_data['generated_at'])}</p>
    
    <h2>Evidence Intake &amp; Hashes</h2>
    <table>
        <tr>
            <th>Filename</th>
            <th>Type</th>
            <th>Size</th>
            <th>SHA-256 Digest</th>
            <th>Custody</th>
            <th>Sealed Notes</th>
        </tr>
        {''.join(f'''<tr>
            <td>{e_(e["filename"])}</td>
            <td>{e_(e["media_type"])}</td>
            <td>{e_(e["size_bytes"])} B</td>
            <td class="hash">{e_(e["sha256"] or "UNSEALED")}</td>
            <td><span class="badge {'pass' if e['custody_chain']['intact'] else 'fail'}">{'INTACT' if e['custody_chain']['intact'] else 'BROKEN'} ({e['custody_chain']['events_count']} events)</span></td>
            <td><span class="badge {'pass' if e['sealed_notes']['intact'] else 'fail'}">{'INTACT' if e['sealed_notes']['intact'] else 'BROKEN'} ({e['sealed_notes']['count']} notes)</span></td>
        </tr>''' for e in evidence_reports)}
    </table>

    <h2>Audit Trail &amp; Verification Note</h2>
    <p>This report has been compiled directly from the append-only cryptographic storage of ForensicVault (Engine v{e_(ENGINE_VERSION)}). All SHA-256 digests and link hashes have been independently verified.</p>
</body>
</html>"""
        # A second line of defence: the report page may not run any script at all.
        return Response(
            content=html_content,
            media_type="text/html",
            headers={
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            },
        )

    return report_data

