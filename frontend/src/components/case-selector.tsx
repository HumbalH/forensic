"use client";

import { type FormEvent, useState } from "react";
import { type CaseItem, createCase } from "@/lib/api";

type Props = {
  cases: CaseItem[];
  selectedCaseId: string | null;
  onSelectCase: (caseId: string) => void;
  canCreateCase: boolean;
  csrfToken: string;
  onCaseCreated: () => void;
};

export function CaseSelector({
  cases,
  selectedCaseId,
  onSelectCase,
  canCreateCase,
  csrfToken,
  onCaseCreated,
}: Props) {
  const [showCreate, setShowCreate] = useState(false);
  const [caseNumber, setCaseNumber] = useState("");
  const [title, setTitle] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (!caseNumber.trim() || !title.trim()) {
      setError("Please provide both case number and title.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await createCase(caseNumber.trim(), title.trim(), csrfToken);
      setCaseNumber("");
      setTitle("");
      setShowCreate(false);
      onCaseCreated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create case.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="rounded-xl border border-zinc-200/80 bg-white/50 p-5 shadow-sm backdrop-blur dark:border-zinc-800/80 dark:bg-zinc-900/50">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="flex h-2.5 w-2.5 rounded-full bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.5)]"></span>
            <h2 className="text-base font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
              Active Investigation Cases
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-zinc-600 dark:text-zinc-400">
            Cryptographically sealed containers for digital evidence and custody tracking.
          </p>
        </div>

        {canCreateCase && (
          <button
            type="button"
            onClick={() => setShowCreate(!showCreate)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-900 px-3 py-1.5 text-xs font-medium text-white shadow hover:bg-zinc-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-zinc-900 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-200"
          >
            <span>{showCreate ? "Cancel" : "+ New Case"}</span>
          </button>
        )}
      </div>

      {showCreate && (
        <form
          onSubmit={handleCreate}
          className="mt-4 rounded-lg border border-zinc-200 bg-zinc-50/50 p-4 dark:border-zinc-800 dark:bg-zinc-950/40"
        >
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="new-case-number" className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                Case Identifier (e.g. CASE-2026-X45)
              </label>
              <input
                id="new-case-number"
                type="text"
                value={caseNumber}
                onChange={(e) => setCaseNumber(e.target.value)}
                placeholder="CASE-2026-001"
                required
                className="mt-1 w-full rounded-md border border-zinc-300 bg-white px-3 py-1.5 text-sm focus:border-zinc-900 focus:ring-1 focus:ring-zinc-900 dark:border-zinc-700 dark:bg-zinc-900 dark:focus:border-zinc-300 dark:focus:ring-zinc-300"
              />
            </div>
            <div>
              <label htmlFor="new-case-title" className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                Case Title / Brief
              </label>
              <input
                id="new-case-title"
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Operation CyberTrace Evidence"
                required
                className="mt-1 w-full rounded-md border border-zinc-300 bg-white px-3 py-1.5 text-sm focus:border-zinc-900 focus:ring-1 focus:ring-zinc-900 dark:border-zinc-700 dark:bg-zinc-900 dark:focus:border-zinc-300 dark:focus:ring-zinc-300"
              />
            </div>
          </div>

          {error && (
            <p role="alert" className="mt-2 text-xs text-red-700 dark:text-red-400">
              {error}
            </p>
          )}

          <div className="mt-3 flex justify-end gap-2">
            <button
              type="submit"
              disabled={submitting}
              className="rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {submitting ? "Sealing Case..." : "Create Case"}
            </button>
          </div>
        </form>
      )}

      <div className="mt-4 flex flex-wrap gap-2">
        {cases.length === 0 ? (
          <p className="text-xs text-zinc-600 dark:text-zinc-400 italic">No cases found for your account.</p>
        ) : (
          cases.map((c) => {
            const isSelected = c.id === selectedCaseId;
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => onSelectCase(c.id)}
                className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-left text-xs transition-all ${
                  isSelected
                    ? "border-emerald-500/80 bg-emerald-50/50 shadow-sm dark:border-emerald-500/40 dark:bg-emerald-950/20"
                    : "border-zinc-200 bg-white/80 hover:border-zinc-300 dark:border-zinc-800 dark:bg-zinc-900/80 dark:hover:border-zinc-700"
                }`}
              >
                <div>
                  <div className="font-mono font-bold tracking-tight text-zinc-900 dark:text-zinc-100">
                    {c.case_number}
                  </div>
                  <div className="line-clamp-1 max-w-[200px] text-zinc-600 dark:text-zinc-400">
                    {c.title}
                  </div>
                </div>
                {isSelected && (
                  <span className="ml-1 rounded-full bg-emerald-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                    Active
                  </span>
                )}
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}

