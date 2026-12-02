"use client";

import { useEffect, useState } from "react";
import { type VerificationHistoryItem, listVerifications } from "@/lib/api";
import { SeverityBadge, severityLabel } from "./severity-badge";

type Props = {
  caseId: string;
  evidenceId: string;
  // Bumped by the parent after each new verify, so the list reloads.
  refreshKey: number;
};

function when(iso: string) {
  return new Date(iso).toLocaleString();
}

function shortHash(hash: string) {
  return hash ? `${hash.slice(0, 16)}…` : "(file incomplete)";
}

/**
 * Every saved verification of one item, newest first, with a side-by-side comparison
 * of any two runs. The two newest are compared by default, which after a tamper is
 * exactly the "before and after" a reviewer wants to see.
 */
export function VerificationHistory({ caseId, evidenceId, refreshKey }: Props) {
  const [loaded, setLoaded] = useState<{ key: number; items: VerificationHistoryItem[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  // null means "the newest two"; once the user picks, their choice is kept.
  const [picked, setPicked] = useState<string[] | null>(null);

  useEffect(() => {
    let cancelled = false;
    listVerifications(caseId, evidenceId)
      .then((items) => {
        if (cancelled) return;
        setLoaded({ key: refreshKey, items });
        setError(null);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Could not load the history.");
      });
    return () => {
      cancelled = true;
    };
  }, [caseId, evidenceId, refreshKey]);

  const items = loaded?.items ?? [];
  const selected = (picked ?? items.slice(0, 2).map((v) => v.id)).filter((id) =>
    items.some((v) => v.id === id),
  );
  const pair = items
    .filter((v) => selected.includes(v.id))
    .sort((a, b) => a.verified_at.localeCompare(b.verified_at));

  function toggle(id: string) {
    const current = selected;
    if (current.includes(id)) {
      setPicked(current.filter((x) => x !== id));
    } else {
      // Keep at most two: picking a third replaces the older pick.
      setPicked([...current, id].slice(-2));
    }
  }

  return (
    <section aria-labelledby={`history-${evidenceId}`} className="mt-6">
      <h4
        id={`history-${evidenceId}`}
        className="text-xs font-semibold uppercase tracking-wider text-zinc-700 dark:text-zinc-300"
      >
        Verification history
      </h4>

      {error && (
        <p role="alert" className="mt-2 text-xs text-red-700 dark:text-red-400">
          {error}
        </p>
      )}

      {!loaded && !error && (
        <p role="status" className="mt-2 text-xs text-zinc-600 dark:text-zinc-400">
          Loading history…
        </p>
      )}

      {loaded && items.length === 0 && (
        <p className="mt-2 text-xs text-zinc-600 dark:text-zinc-400">
          No verifications yet. Each verify run is saved here so results can be compared.
        </p>
      )}

      {items.length > 0 && (
        <div className="mt-2 overflow-x-auto rounded-lg border border-zinc-200 dark:border-zinc-800">
          <table className="w-full text-left text-xs">
            <caption className="sr-only">
              Saved verification runs for this item, newest first. Tick two runs to compare them.
            </caption>
            <thead className="bg-zinc-50 text-zinc-700 dark:bg-zinc-900 dark:text-zinc-300">
              <tr>
                <th scope="col" className="px-2 py-1.5 font-medium">
                  Compare
                </th>
                <th scope="col" className="px-2 py-1.5 font-medium">
                  When
                </th>
                <th scope="col" className="px-2 py-1.5 font-medium">
                  By
                </th>
                <th scope="col" className="px-2 py-1.5 font-medium">
                  Result
                </th>
                <th scope="col" className="px-2 py-1.5 font-medium">
                  Severity
                </th>
                <th scope="col" className="px-2 py-1.5 font-medium">
                  Rule
                </th>
                <th scope="col" className="px-2 py-1.5 text-right font-medium">
                  Time
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
              {items.map((v) => (
                <tr key={v.id} className={selected.includes(v.id) ? "bg-zinc-50 dark:bg-zinc-900/60" : ""}>
                  <td className="px-2 py-1.5">
                    <input
                      type="checkbox"
                      checked={selected.includes(v.id)}
                      onChange={() => toggle(v.id)}
                      aria-label={`Compare the run from ${when(v.verified_at)}`}
                      className="h-4 w-4"
                    />
                  </td>
                  <td className="whitespace-nowrap px-2 py-1.5">{when(v.verified_at)}</td>
                  <td className="px-2 py-1.5 font-mono">{v.verified_by_username}</td>
                  <td className="px-2 py-1.5 font-semibold">{v.ok ? "PASS" : "FAIL"}</td>
                  <td className="px-2 py-1.5">
                    <SeverityBadge severity={v.severity} />
                  </td>
                  <td className="px-2 py-1.5 font-mono">{v.rule}</td>
                  <td className="whitespace-nowrap px-2 py-1.5 text-right font-mono">{v.duration_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {pair.length === 2 && <Comparison earlier={pair[0]} later={pair[1]} />}
      {items.length > 1 && pair.length < 2 && (
        <p className="mt-2 text-xs text-zinc-600 dark:text-zinc-400">Tick two runs to compare them.</p>
      )}
    </section>
  );
}

function Comparison({
  earlier,
  later,
}: {
  earlier: VerificationHistoryItem;
  later: VerificationHistoryItem;
}) {
  const checkRules = Array.from(
    new Set([...earlier.checks.map((c) => c.rule), ...later.checks.map((c) => c.rule)]),
  );
  const checkOf = (v: VerificationHistoryItem, rule: string) => {
    const check = v.checks.find((c) => c.rule === rule);
    return check ? (check.ok ? "PASS" : "FAIL") : "—";
  };
  const rows: { label: string; before: string; after: string; mono?: boolean }[] = [
    { label: "Result", before: earlier.ok ? "PASS" : "FAIL", after: later.ok ? "PASS" : "FAIL" },
    { label: "Severity", before: severityLabel(earlier.severity), after: severityLabel(later.severity) },
    { label: "Decisive rule", before: earlier.rule, after: later.rule, mono: true },
    { label: "Reason", before: earlier.reason, after: later.reason },
    {
      label: "Calculated SHA-256",
      before: shortHash(earlier.calculated_sha256),
      after: shortHash(later.calculated_sha256),
      mono: true,
    },
    ...checkRules.map((rule) => ({
      label: rule,
      before: checkOf(earlier, rule),
      after: checkOf(later, rule),
      mono: true,
    })),
  ];
  const changed = rows.filter((r) => r.before !== r.after).length;
  const summary =
    earlier.ok === later.ok
      ? `Both runs ${later.ok ? "passed" : "failed"}; ${changed} field${changed === 1 ? "" : "s"} differ.`
      : later.ok
        ? `The item passed again after failing (${earlier.rule}).`
        : `The item failed after passing: ${later.rule} (${severityLabel(later.severity)}).`;

  return (
    <div className="mt-3 rounded-lg border border-zinc-200 p-3 dark:border-zinc-800">
      <h5 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">Comparison</h5>
      <p className="mt-1 text-xs text-zinc-700 dark:text-zinc-300">{summary}</p>
      <div className="mt-2 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <caption className="sr-only">
            Run from {when(earlier.verified_at)} compared with run from {when(later.verified_at)}
          </caption>
          <thead className="text-zinc-700 dark:text-zinc-300">
            <tr>
              <th scope="col" className="py-1 pr-2 font-medium">
                Field
              </th>
              <th scope="col" className="py-1 pr-2 font-medium">
                Earlier ({when(earlier.verified_at)})
              </th>
              <th scope="col" className="py-1 pr-2 font-medium">
                Later ({when(later.verified_at)})
              </th>
              <th scope="col" className="py-1 font-medium">
                Change
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
            {rows.map((row) => {
              const differs = row.before !== row.after;
              return (
                <tr key={row.label} className={differs ? "bg-amber-50 dark:bg-amber-950/30" : ""}>
                  <th scope="row" className={`py-1 pr-2 font-medium ${row.mono ? "font-mono" : ""}`}>
                    {row.label}
                  </th>
                  <td className={`py-1 pr-2 ${row.mono ? "font-mono" : ""}`}>{row.before}</td>
                  <td className={`py-1 pr-2 ${row.mono ? "font-mono" : ""}`}>{row.after}</td>
                  <td className="py-1 font-semibold">{differs ? "Changed" : "Same"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-xs text-zinc-700 dark:text-zinc-300">
        <span className="font-semibold">Latest recommended action:</span> {later.recommended_action}
      </p>
    </div>
  );
}
