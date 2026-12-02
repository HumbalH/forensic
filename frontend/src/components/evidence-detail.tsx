"use client";

import { useState } from "react";
import {
  type Assessment,
  type CaseMember,
  type EvidenceItem,
  type EvidenceManifest,
  type EvidenceVerification,
  getEvidenceManifest,
  verifyEvidenceIntegrity,
} from "@/lib/api";
import { CustodyPanel } from "./custody-panel";
import { NotesPanel } from "./notes-panel";
import { SeverityBadge } from "./severity-badge";
import { TabPanel, Tabs } from "./tabs";
import { VerificationHistory } from "./verification-history";

type Props = {
  evidence: EvidenceItem;
  caseId: string;
  currentUserId: string;
  onCustodyChanged: () => void;
  onVerified: () => void;
  canVerify: boolean;
  canReadNotes: boolean;
  canSealNotes: boolean;
  csrfToken: string;
  caseMembers: CaseMember[];
};

const CONFIDENCE_TEXT: Record<string, string> = {
  certain: "Certain: a cryptographic hash comparison",
  high: "High: a content check, which a crafted file could get past",
  low: "Low: no standard rule; review the reason and the audit log",
};

export function EvidenceDetail({
  evidence,
  caseId,
  currentUserId,
  onCustodyChanged,
  onVerified,
  canVerify,
  canReadNotes,
  canSealNotes,
  csrfToken,
  caseMembers,
}: Props) {
  const [tab, setTab] = useState<"custody" | "notes">("custody");
  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState<EvidenceVerification | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [historyKey, setHistoryKey] = useState(0);
  const [manifest, setManifest] = useState<EvidenceManifest | null>(null);
  const [manifestOpen, setManifestOpen] = useState(false);
  const [manifestError, setManifestError] = useState<string | null>(null);

  async function toggleManifest() {
    if (manifestOpen) {
      setManifestOpen(false);
      return;
    }
    setManifestOpen(true);
    setManifestError(null);
    try {
      setManifest(await getEvidenceManifest(caseId, evidence.id));
    } catch (err) {
      setManifestError(err instanceof Error ? err.message : "Could not load the manifest.");
    }
  }

  async function handleVerify() {
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await verifyEvidenceIntegrity(caseId, evidence.id, csrfToken);
      setVerification(res);
      setHistoryKey((k) => k + 1);
      onVerified();
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : "Verification request failed.");
    } finally {
      setVerifying(false);
    }
  }

  // The run just made here is newer than the list the dashboard last loaded.
  const current: Assessment | null = verification
    ? {
        rule: verification.rule,
        severity: verification.severity,
        confidence: verification.confidence,
        recommended_action: verification.recommended_action,
        basis: "verification",
      }
    : (evidence.assessment ?? null);
  const basisText = verification
    ? "From the verification you just ran."
    : evidence.last_verification
      ? `From the latest verification, ${new Date(evidence.last_verification.verified_at).toLocaleString()} by ${evidence.last_verification.verified_by_username}.`
      : "From the item's status.";

  return (
    <section
      aria-labelledby={`evidence-title-${evidence.id}`}
      className="rounded-xl border border-zinc-200/80 bg-white/60 p-5 shadow-sm backdrop-blur dark:border-zinc-800/80 dark:bg-zinc-900/60"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-zinc-200 pb-4 dark:border-zinc-800">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h3
              id={`evidence-title-${evidence.id}`}
              className="text-base font-bold text-zinc-900 dark:text-zinc-100"
            >
              {evidence.original_filename}
            </h3>
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${
                evidence.status === "sealed"
                  ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
                  : evidence.status === "rejected"
                    ? "bg-red-100 text-red-800 dark:bg-red-950/60 dark:text-red-300"
                    : "bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300"
              }`}
            >
              <span className="sr-only">Status: </span>
              {evidence.status}
            </span>
          </div>
          <p className="mt-1 font-mono text-xs text-zinc-600 dark:text-zinc-400">
            {evidence.media_type} &middot; {(evidence.declared_size_bytes / 1024).toFixed(1)} KB &middot;{" "}
            {evidence.total_chunks} chunks
          </p>
          {evidence.status === "rejected" && (
            <p className="mt-1 text-xs text-red-700 dark:text-red-400">
              Rejected by <span className="font-mono">{evidence.rejection_rule}</span>:{" "}
              {evidence.rejection_reason}
            </p>
          )}
        </div>

        {canVerify && evidence.status === "sealed" && (
          <button
            type="button"
            onClick={handleVerify}
            disabled={verifying}
            aria-busy={verifying}
            className="rounded-lg bg-zinc-900 px-3 py-1.5 text-xs font-semibold text-white shadow hover:bg-zinc-800 disabled:opacity-50 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-200"
          >
            {verifying ? "Verifying SHA-256…" : "Verify Hash Integrity"}
          </button>
        )}
      </div>

      {current && (
        <div className="mt-3 rounded-lg border border-zinc-200 p-3 dark:border-zinc-800">
          <div className="flex flex-wrap items-center gap-2">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
              Current assessment
            </h4>
            <SeverityBadge severity={current.severity} rule={current.rule} />
            <span className="font-mono text-[11px] text-zinc-600 dark:text-zinc-400">{current.rule}</span>
          </div>
          <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            <dt className="font-medium text-zinc-600 dark:text-zinc-400">Recommended action</dt>
            <dd className="text-zinc-900 dark:text-zinc-100">{current.recommended_action}</dd>
            <dt className="font-medium text-zinc-600 dark:text-zinc-400">Confidence</dt>
            <dd className="text-zinc-900 dark:text-zinc-100">
              {CONFIDENCE_TEXT[current.confidence] ?? current.confidence}
            </dd>
            <dt className="font-medium text-zinc-600 dark:text-zinc-400">Based on</dt>
            <dd className="text-zinc-900 dark:text-zinc-100">{basisText}</dd>
          </dl>
        </div>
      )}

      {evidence.sha256 && (
        <div className="mt-3 rounded-lg bg-zinc-50 p-3 dark:bg-zinc-950/50">
          <div className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Sealed SHA-256 Digest:</div>
          <div className="mt-0.5 break-all font-mono text-xs font-semibold text-zinc-900 dark:text-zinc-100">
            {evidence.sha256}
          </div>
          <button
            type="button"
            onClick={toggleManifest}
            aria-expanded={manifestOpen}
            className="mt-2 text-[11px] font-semibold text-emerald-700 underline-offset-2 hover:underline dark:text-emerald-400"
          >
            {manifestOpen ? "Hide SHA-256 manifest" : "Show SHA-256 manifest (FR-3)"}
          </button>
          {manifestOpen && manifestError && (
            <p className="mt-2 text-xs text-red-600 dark:text-red-400">{manifestError}</p>
          )}
          {manifestOpen && manifest && (
            <div className="mt-2 space-y-2 text-xs">
              <div
                className={
                  manifest.manifest_ok
                    ? "text-emerald-700 dark:text-emerald-400"
                    : "text-red-700 dark:text-red-400"
                }
              >
                <span className="font-semibold">{manifest.manifest_ok ? "PASS" : "FAIL"}</span>{" "}
                <span className="font-mono text-[10px]">{manifest.rule}</span> {manifest.reason}
              </div>
              <div className="font-mono text-[10px] break-all text-zinc-600 dark:text-zinc-400">
                Manifest SHA-256: {manifest.manifest_sha256}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-[10px]">
                  <caption className="sr-only">Chunk hashes recorded at intake</caption>
                  <thead className="text-zinc-500">
                    <tr>
                      <th scope="col" className="py-1 pr-3 font-medium">Chunk</th>
                      <th scope="col" className="py-1 pr-3 font-medium">Bytes</th>
                      <th scope="col" className="py-1 font-medium">SHA-256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {manifest.manifest.chunks.map((chunk) => (
                      <tr key={chunk.index} className="border-t border-zinc-200 dark:border-zinc-800">
                        <td className="py-1 pr-3">{chunk.index}</td>
                        <td className="py-1 pr-3">{chunk.size_bytes}</td>
                        <td className="py-1 break-all">{chunk.sha256}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Always rendered, so screen readers announce each new result. */}
      <div role="status" aria-live="polite">
        {verification && (
          <div
            className={`mt-3 rounded-lg p-3 text-xs ${
              verification.ok
                ? "border border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-200"
                : "border border-red-200 bg-red-50 text-red-900 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200"
            }`}
          >
            <div className="flex flex-wrap items-center gap-2 font-bold">
              <span>
                {verification.ok ? "Verified: " : "Integrity failure: "}
                {verification.reason}
              </span>
              <SeverityBadge severity={verification.severity} />
            </div>
            <div className="mt-0.5 font-mono text-[11px]">rule {verification.rule}</div>
            {!verification.ok && (
              <p className="mt-1">
                <span className="font-semibold">Recommended action:</span> {verification.recommended_action}
              </p>
            )}
            <ul className="mt-2 space-y-0.5">
              {verification.checks.map((check) => (
                <li key={check.rule} className="flex gap-2">
                  <span className="w-9 shrink-0 font-semibold">{check.ok ? "PASS" : "FAIL"}</span>
                  <span>
                    <span className="font-mono text-[11px]">{check.rule}</span> {check.reason}
                  </span>
                </li>
              ))}
            </ul>
            <div className="mt-2 break-all font-mono text-[11px]">
              <div>Calculated: {verification.calculated_sha256 || "(file incomplete)"}</div>
              <div>Recorded:&nbsp;&nbsp; {verification.recorded_sha256}</div>
              <div className="mt-1">
                {verification.chunks_checked} chunks re-hashed in {verification.duration_ms} ms · engine{" "}
                {verification.engine_version}
              </div>
            </div>
          </div>
        )}
      </div>

      {verifyError && (
        <p role="alert" className="mt-3 text-xs text-red-700 dark:text-red-400">
          {verifyError}
        </p>
      )}

      {evidence.status === "sealed" && (
        <VerificationHistory caseId={caseId} evidenceId={evidence.id} refreshKey={historyKey} />
      )}

      <div className="mt-6">
        <Tabs
          prefix={`evidence-${evidence.id}`}
          label="Evidence records"
          active={tab}
          onChange={setTab}
          className="flex border-b border-zinc-200 dark:border-zinc-800"
          tabs={[
            { id: "custody" as const, label: "Chain of Custody (FR-4)" },
            ...(canReadNotes ? [{ id: "notes" as const, label: "Sealed Notes (FR-5)" }] : []),
          ]}
          tabClassName={(selected) =>
            `border-b-2 px-4 py-2 text-xs font-semibold transition-colors ${
              selected
                ? "border-emerald-600 text-emerald-700 dark:border-emerald-400 dark:text-emerald-400"
                : "border-transparent text-zinc-600 hover:text-zinc-800 dark:text-zinc-400 dark:hover:text-zinc-200"
            }`
          }
        />

        <TabPanel prefix={`evidence-${evidence.id}`} id={tab} className="pt-4">
          {tab === "custody" && (
            <CustodyPanel
              caseId={caseId}
              evidenceId={evidence.id}
              currentCustodianId={evidence.current_custodian_id}
              currentUserId={currentUserId}
              csrfToken={csrfToken}
              caseMembers={caseMembers}
              onTransferred={onCustodyChanged}
            />
          )}

          {tab === "notes" && canReadNotes && (
            <NotesPanel
              caseId={caseId}
              evidenceId={evidence.id}
              canSealNote={canSealNotes}
              csrfToken={csrfToken}
            />
          )}
        </TabPanel>
      </div>
    </section>
  );
}
