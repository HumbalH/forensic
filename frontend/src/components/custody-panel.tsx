"use client";

import { type FormEvent, useCallback, useEffect, useState } from "react";
import {
  type CaseMember,
  type CustodyLog,
  listCustodyEvents,
  transferCustody,
} from "@/lib/api";
import { useConfirm } from "./confirm-dialog";

type Props = {
  caseId: string;
  evidenceId: string;
  currentCustodianId: string;
  currentUserId: string;
  csrfToken: string;
  caseMembers: CaseMember[];
  onTransferred: () => void;
};

export function CustodyPanel({
  caseId,
  evidenceId,
  currentCustodianId,
  currentUserId,
  csrfToken,
  caseMembers,
  onTransferred,
}: Props) {
  const [log, setLog] = useState<CustodyLog | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Transfer form
  const [showTransfer, setShowTransfer] = useState(false);
  const [toUserId, setToUserId] = useState("");
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const { confirm, dialog } = useConfirm();

  const isCurrentHolder = currentUserId === currentCustodianId;

  const loadCustody = useCallback(async () => {
    try {
      setLog(await listCustodyEvents(caseId, evidenceId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load custody log.");
    } finally {
      setLoading(false);
    }
  }, [caseId, evidenceId]);

  useEffect(() => {
    let cancelled = false;
    listCustodyEvents(caseId, evidenceId)
      .then((data) => {
        if (!cancelled) setLog(data);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load custody log.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [caseId, evidenceId]);

  const nameOf = (userId: string | null) =>
    userId ? (caseMembers.find((m) => m.user_id === userId)?.username ?? userId.slice(0, 8)) : "-";
  // Only analysts on the case may hold evidence; the server enforces the same rule.
  const recipients = caseMembers.filter((m) => m.role === "analyst" && m.user_id !== currentUserId);

  async function handleTransfer(e: FormEvent) {
    e.preventDefault();
    if (!toUserId || !reason.trim()) {
      setError("Please select a recipient and provide a transfer reason.");
      return;
    }
    const recipient = nameOf(toUserId);
    const confirmed = await confirm({
      title: `Transfer custody to ${recipient}?`,
      body: "You will no longer hold this evidence. The transfer is signed into the custody chain and cannot be undone.",
      details: [
        { label: "From", value: `${nameOf(currentUserId)} (you)` },
        { label: "To", value: recipient },
        { label: "Reason", value: reason.trim() },
      ],
      confirmLabel: "Transfer custody",
      permanent: true,
    });
    if (!confirmed) return;
    setSubmitting(true);
    setError(null);
    try {
      await transferCustody(caseId, evidenceId, toUserId, reason.trim(), csrfToken);
      setShowTransfer(false);
      setToUserId("");
      setReason("");
      await loadCustody();
      onTransferred();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Custody transfer failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-4">
      {dialog}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-200 pb-3 dark:border-zinc-800">
        <div className="flex items-center gap-2">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
            Chain of Custody Log (FR-4)
          </h4>
          {log && (
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                log.chain_intact
                  ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
                  : "bg-red-100 text-red-800 dark:bg-red-950/60 dark:text-red-300"
              }`}
            >
              {log.chain_intact ? "✓ Chain Intact" : "⚠ Chain Broken"}
            </span>
          )}
          <span className="text-[11px] text-zinc-600 dark:text-zinc-400">
            Held by <strong className="font-mono">{nameOf(currentCustodianId)}</strong>
            {isCurrentHolder && " (you)"}
          </span>
        </div>

        {isCurrentHolder && (
          <button
            type="button"
            onClick={() => setShowTransfer(!showTransfer)}
            className="rounded-md bg-zinc-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-zinc-800 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-200"
          >
            {showTransfer ? "Cancel" : "Transfer Custody"}
          </button>
        )}
      </div>

      {showTransfer && (
        <form
          onSubmit={handleTransfer}
          className="rounded-lg border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-800 dark:bg-zinc-950/50 text-xs space-y-3"
        >
          <div>
            <label htmlFor="custody-recipient" className="block font-medium text-zinc-700 dark:text-zinc-300">
              Transfer To (Case Analyst)
            </label>
            <select
              id="custody-recipient"
              value={toUserId}
              onChange={(e) => setToUserId(e.target.value)}
              required
              className="mt-1 w-full rounded border border-zinc-300 bg-white p-1.5 text-xs dark:border-zinc-700 dark:bg-zinc-900"
            >
              <option value="">Select recipient...</option>
              {recipients.map((m) => (
                <option key={m.user_id} value={m.user_id}>
                  {m.username} ({m.role})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="custody-reason" className="block font-medium text-zinc-700 dark:text-zinc-300">
              Reason for Custody Transfer
            </label>
            <input
              id="custody-reason"
              minLength={3}
              maxLength={1000}
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="e.g. Handover for forensic memory extraction and analysis"
              required
              className="mt-1 w-full rounded border border-zinc-300 bg-white p-1.5 text-xs dark:border-zinc-700 dark:bg-zinc-900"
            />
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="submit"
              disabled={submitting}
              className="rounded bg-emerald-600 px-3 py-1 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {submitting ? "Signing Transfer..." : "Confirm & Sign Transfer"}
            </button>
          </div>
        </form>
      )}

      {error && (
        <p role="alert" className="text-xs text-red-700 dark:text-red-400">
          {error}
        </p>
      )}

      {loading ? (
        <p className="text-xs text-zinc-600 dark:text-zinc-400">Loading custody events…</p>
      ) : !log || log.events.length === 0 ? (
        <p className="text-xs text-zinc-600 dark:text-zinc-400 italic">No custody events recorded yet.</p>
      ) : (
        <div className="relative border-l-2 border-zinc-200 pl-4 dark:border-zinc-800 space-y-4">
          {log.events.map((ev) => (
            <div key={ev.id} className="relative text-xs">
              <span className="absolute -left-[21px] top-1 h-2.5 w-2.5 rounded-full bg-zinc-400 dark:bg-zinc-600"></span>
              <div className="flex items-center gap-2">
                <span className="font-mono font-bold text-zinc-900 dark:text-zinc-100">
                  #{ev.sequence_no}
                </span>
                <span className="rounded bg-zinc-100 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                  {ev.event_type}
                </span>
                <span className="text-[11px] text-zinc-600 dark:text-zinc-400">
                  {new Date(ev.occurred_at).toLocaleString()}
                </span>
              </div>

              <p className="mt-1 text-[11px] text-zinc-600 dark:text-zinc-400">
                {nameOf(ev.from_user_id)} &rarr; {nameOf(ev.to_user_id)}
              </p>
              <p className="mt-0.5 font-medium text-zinc-800 dark:text-zinc-200">
                {ev.reason}
              </p>

              <div className="mt-1 font-mono text-[10px] text-zinc-600 dark:text-zinc-400 space-y-0.5">
                <div>
                  <span className="text-zinc-600 dark:text-zinc-400">Event Hash:</span>{" "}
                  <span className="break-all">{ev.event_hash}</span>
                </div>
                {ev.previous_hash && (
                  <div>
                    <span className="text-zinc-600 dark:text-zinc-400">Prev Hash:</span>{" "}
                    <span className="break-all">{ev.previous_hash}</span>
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

