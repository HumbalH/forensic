"use client";

import { type FormEvent, useCallback, useEffect, useState } from "react";

import {
  type AuditEntry,
  AUDIT_EXPORT_URL,
  type ChainVerification,
  listAuditEvents,
  shareInFlight,
  verifyAuditChain,
} from "@/lib/api";

const PAGE_SIZE = 25;
const ACTION_PATTERN = /^[a-z_]+(\.[a-z_]+)+$/;

const OUTCOME_CLASSES: Record<AuditEntry["outcome"], string> = {
  success: "text-emerald-700 dark:text-emerald-400",
  denied: "text-amber-700 dark:text-amber-400",
  failure: "text-red-700 dark:text-red-400",
};

const BUTTON_CLASS =
  "rounded-md border border-zinc-300 px-3 py-1.5 text-sm font-medium hover:bg-zinc-100 " +
  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-zinc-900 " +
  "disabled:opacity-60 dark:border-zinc-700 dark:hover:bg-zinc-800 " +
  "dark:focus-visible:outline-zinc-100";

export function AuditPanel() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionInput, setActionInput] = useState("");
  const [action, setAction] = useState("");
  const [verification, setVerification] = useState<ChainVerification | null>(null);
  const [verifying, setVerifying] = useState(false);

  const load = useCallback(
    async (beforeSequence?: number) => {
      setLoading(true);
      setError(null);
      try {
        const page = await listAuditEvents({
          limit: PAGE_SIZE,
          beforeSequence,
          action: action || undefined,
        });
        setEntries((current) => (beforeSequence ? [...current, ...page] : page));
        setHasMore(page.length === PAGE_SIZE);
      } catch (caught) {
        setError(caught instanceof Error ? caught.message : "Could not load the audit log.");
      } finally {
        setLoading(false);
      }
    },
    [action],
  );

  useEffect(() => {
    let cancelled = false;
    // audit.read is logged per request, so a double mount must not send two.
    shareInFlight(`audit:${action}`, () =>
      listAuditEvents({ limit: PAGE_SIZE, action: action || undefined }),
    )
      .then((page) => {
        if (cancelled) return;
        setEntries(page);
        setHasMore(page.length === PAGE_SIZE);
        setError(null);
      })
      .catch((caught: unknown) => {
        if (!cancelled) {
          setError(caught instanceof Error ? caught.message : "Could not load the audit log.");
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [action]);

  function handleFilter(event: FormEvent) {
    event.preventDefault();
    const value = actionInput.trim();
    if (value && !ACTION_PATTERN.test(value)) {
      setError("Enter an action like auth.login.");
      return;
    }
    setError(null);
    setLoading(true);
    setAction(value);
  }

  async function handleVerify() {
    setVerifying(true);
    setVerification(null);
    try {
      setVerification(await verifyAuditChain());
      await load();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not verify the audit log.");
    } finally {
      setVerifying(false);
    }
  }

  return (
    <section aria-labelledby="audit-heading">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 id="audit-heading" className="text-lg font-semibold tracking-tight">
            Audit log
          </h2>
          <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
            Append-only and hash-chained. Newest first.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <form onSubmit={handleFilter} className="flex items-center gap-2">
            <label htmlFor="action-filter" className="sr-only">
              Filter by action
            </label>
            <input
              id="action-filter"
              placeholder="Filter, e.g. auth.login"
              maxLength={64}
              spellCheck={false}
              value={actionInput}
              onChange={(event) => setActionInput(event.target.value)}
              className="w-48 rounded-md border border-zinc-300 bg-white px-3 py-1.5 font-mono text-xs outline-none focus-visible:border-zinc-900 dark:border-zinc-700 dark:bg-zinc-900 dark:focus-visible:border-zinc-200"
            />
            <button type="submit" className={BUTTON_CLASS}>
              Apply
            </button>
          </form>
          <button
            type="button"
            onClick={handleVerify}
            disabled={verifying}
            className={BUTTON_CLASS}
          >
            {verifying ? "Verifying…" : "Verify chain"}
          </button>
          <a href={AUDIT_EXPORT_URL} download className={BUTTON_CLASS}>
            Export full log (JSON)
          </a>
        </div>
      </div>

      {verification && (
        <p
          role="status"
          className={`mt-3 rounded-md border px-3 py-2 text-sm ${
            verification.ok
              ? "border-emerald-300 text-emerald-800 dark:border-emerald-800 dark:text-emerald-300"
              : "border-red-300 text-red-800 dark:border-red-800 dark:text-red-300"
          }`}
        >
          {verification.reason} <span className="font-mono text-xs">({verification.rule})</span>
        </p>
      )}

      {error && (
        <p role="alert" className="mt-3 text-sm text-red-700 dark:text-red-400">
          {error}
        </p>
      )}

      <div className="mt-4 overflow-x-auto rounded-md border border-zinc-200 dark:border-zinc-800">
        <table className="w-full min-w-[720px] text-left text-sm">
          <thead className="bg-zinc-50 text-xs text-zinc-600 dark:bg-zinc-900 dark:text-zinc-400">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">#</th>
              <th scope="col" className="px-3 py-2 font-medium">Time</th>
              <th scope="col" className="px-3 py-2 font-medium">Action</th>
              <th scope="col" className="px-3 py-2 font-medium">Outcome</th>
              <th scope="col" className="px-3 py-2 font-medium">Rule</th>
              <th scope="col" className="px-3 py-2 font-medium">Role</th>
              <th scope="col" className="px-3 py-2 font-medium">Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
            {entries.map((entry) => (
              <tr key={entry.sequence_no}>
                <td className="px-3 py-2 tabular-nums">{entry.sequence_no}</td>
                <td className="whitespace-nowrap px-3 py-2 tabular-nums">
                  {new Date(entry.occurred_at).toLocaleString()}
                </td>
                <td className="px-3 py-2 font-mono text-xs">{entry.action}</td>
                <td className={`px-3 py-2 ${OUTCOME_CLASSES[entry.outcome]}`}>{entry.outcome}</td>
                <td className="px-3 py-2 font-mono text-xs">{entry.rule ?? "—"}</td>
                <td className="px-3 py-2">{entry.actor_role ?? "—"}</td>
                <td className="px-3 py-2 font-mono text-xs" title={entry.entry_hash}>
                  {entry.entry_hash.slice(0, 10)}…
                </td>
              </tr>
            ))}
            {!loading && entries.length === 0 && (
              <tr>
                <td colSpan={7} className="px-3 py-6 text-center text-zinc-600 dark:text-zinc-400">
                  No matching events.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {hasMore && (
        <button
          type="button"
          disabled={loading}
          onClick={() => load(entries.at(-1)?.sequence_no)}
          className={`mt-3 ${BUTTON_CLASS}`}
        >
          {loading ? "Loading…" : "Show older"}
        </button>
      )}
    </section>
  );
}
