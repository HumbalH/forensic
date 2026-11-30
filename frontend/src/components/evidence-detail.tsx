"use client";

import { useState } from "react";
import {
  type CaseMember,
  type EvidenceItem,
  type EvidenceManifest,
  type EvidenceVerification,
  getEvidenceManifest,
  verifyEvidenceIntegrity,
} from "@/lib/api";
import { CustodyPanel } from "./custody-panel";
import { NotesPanel } from "./notes-panel";

type Props = {
  evidence: EvidenceItem;
  caseId: string;
  currentUserId: string;
  onCustodyChanged: () => void;
  canVerify: boolean;
  canReadNotes: boolean;
  canSealNotes: boolean;
  csrfToken: string;
  caseMembers: CaseMember[];
};

export function EvidenceDetail({
  evidence,
  caseId,
  currentUserId,
  onCustodyChanged,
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
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : "Verification request failed.");
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="rounded-xl border border-zinc-200/80 bg-white/60 p-5 shadow-sm backdrop-blur dark:border-zinc-800/80 dark:bg-zinc-900/60">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-zinc-200 pb-4 dark:border-zinc-800">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-base font-bold text-zinc-900 dark:text-zinc-100">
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
              {evidence.status}
            </span>
          </div>
          <p className="mt-1 font-mono text-xs text-zinc-500">
            {evidence.media_type} &middot; {(evidence.declared_size_bytes / 1024).toFixed(1)} KB &middot; {evidence.total_chunks} chunks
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
            className="rounded-lg bg-zinc-900 px-3 py-1.5 text-xs font-semibold text-white shadow hover:bg-zinc-800 disabled:opacity-50 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-200"
          >
            {verifying ? "Verifying SHA-256..." : "Verify Hash Integrity"}
          </button>
        )}
      </div>

      {evidence.sha256 && (
        <div className="mt-3 rounded-lg bg-zinc-50 p-3 dark:bg-zinc-950/50">
          <div className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400">
            Sealed SHA-256 Digest:
          </div>
          <div className="mt-0.5 font-mono text-xs font-semibold text-zinc-900 dark:text-zinc-100 break-all">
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

      {verification && (
        <div
          className={`mt-3 rounded-lg p-3 text-xs ${
            verification.ok
              ? "border border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-200"
              : "border border-red-200 bg-red-50 text-red-900 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200"
          }`}
        >
          <div className="font-bold">
            {verification.ok ? "Verified: " : "Integrity failure: "}
            {verification.reason}
          </div>
          <div className="mt-0.5 font-mono text-[10px]">rule {verification.rule}</div>
          <ul className="mt-2 space-y-0.5">
            {verification.checks.map((check) => (
              <li key={check.rule} className="flex gap-2">
                <span className="w-9 shrink-0 font-semibold">{check.ok ? "PASS" : "FAIL"}</span>
                <span>
                  <span className="font-mono text-[10px]">{check.rule}</span> {check.reason}
                </span>
              </li>
            ))}
          </ul>
          <div className="mt-2 font-mono text-[10px] break-all">
            <div>Calculated: {verification.calculated_sha256 || "(file incomplete)"}</div>
            <div>Recorded:&nbsp;&nbsp; {verification.recorded_sha256}</div>
            <div className="mt-1 opacity-80">
              {verification.chunks_checked} chunks re-hashed in {verification.duration_ms} ms ·
              engine {verification.engine_version}
            </div>
          </div>
        </div>
      )}

      {verifyError && (
        <div className="mt-3 text-xs text-red-600 dark:text-red-400">
          {verifyError}
        </div>
      )}

      {/* Tabs */}
      <div className="mt-6">
        <div className="flex border-b border-zinc-200 dark:border-zinc-800">
          <button
            type="button"
            onClick={() => setTab("custody")}
            className={`border-b-2 px-4 py-2 text-xs font-semibold transition-colors ${
              tab === "custody"
                ? "border-emerald-600 text-emerald-600 dark:border-emerald-400 dark:text-emerald-400"
                : "border-transparent text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300"
            }`}
          >
            Chain of Custody (FR-4)
          </button>
          {canReadNotes && (
            <button
              type="button"
              onClick={() => setTab("notes")}
              className={`border-b-2 px-4 py-2 text-xs font-semibold transition-colors ${
                tab === "notes"
                  ? "border-emerald-600 text-emerald-600 dark:border-emerald-400 dark:text-emerald-400"
                  : "border-transparent text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300"
              }`}
            >
              Sealed Notes (FR-5)
            </button>
          )}
        </div>

        <div className="pt-4">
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
        </div>
      </div>
    </div>
  );
}

