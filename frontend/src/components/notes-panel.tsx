"use client";

import { type FormEvent, useCallback, useEffect, useState } from "react";
import { type SealedNotesLog, listSealedNotes, sealNote, shareInFlight } from "@/lib/api";
import { useConfirm } from "./confirm-dialog";

type Props = {
  caseId: string;
  evidenceId: string;
  canSealNote: boolean;
  csrfToken: string;
};

export function NotesPanel({ caseId, evidenceId, canSealNote, csrfToken }: Props) {
  const [log, setLog] = useState<SealedNotesLog | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Form
  const [showAdd, setShowAdd] = useState(false);
  const [content, setContent] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const { confirm, dialog } = useConfirm();

  const loadNotes = useCallback(async () => {
    try {
      setLog(await listSealedNotes(caseId, evidenceId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sealed notes.");
    } finally {
      setLoading(false);
    }
  }, [caseId, evidenceId]);

  useEffect(() => {
    let cancelled = false;
    // Every read of sealed notes is audited, so a double mount must not send two.
    shareInFlight(`notes:${caseId}:${evidenceId}`, () => listSealedNotes(caseId, evidenceId))
      .then((data) => {
        if (!cancelled) setLog(data);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load sealed notes.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [caseId, evidenceId]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!content.trim()) return;
    const confirmed = await confirm({
      title: "Seal this note?",
      body: "Sealed notes are hash-chained to the notes before them. Once sealed, this note can never be edited or deleted.",
      details: [{ label: "Note", value: content.trim() }],
      confirmLabel: "Seal note",
      permanent: true,
    });
    if (!confirmed) return;
    setSubmitting(true);
    setError(null);
    try {
      await sealNote(caseId, evidenceId, content.trim(), csrfToken);
      setContent("");
      setShowAdd(false);
      await loadNotes();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to seal note.");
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
            Cryptographically Sealed Notes (FR-5)
          </h4>
          {log && (
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                log.chain_intact
                  ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
                  : "bg-red-100 text-red-800 dark:bg-red-950/60 dark:text-red-300"
              }`}
            >
              {log.chain_intact ? "✓ Notes Intact" : "⚠ Tamper Detected"}
            </span>
          )}
        </div>

        {canSealNote && (
          <button
            type="button"
            onClick={() => setShowAdd(!showAdd)}
            className="rounded-md bg-zinc-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-zinc-800 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-200"
          >
            {showAdd ? "Cancel" : "+ Seal Note"}
          </button>
        )}
      </div>

      {showAdd && (
        <form
          onSubmit={handleSubmit}
          className="rounded-lg border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-800 dark:bg-zinc-950/50 text-xs space-y-3"
        >
          <div>
            <label htmlFor="note-content" className="block font-medium text-zinc-700 dark:text-zinc-300">
              Forensic Observation / Analysis Notes
            </label>
            <textarea
              id="note-content"
              maxLength={10000}
              rows={3}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="e.g. Memory dump parsed. Found active beaconing to external C2 address at offset 0x4F00."
              required
              className="mt-1 w-full rounded border border-zinc-300 bg-white p-2 text-xs focus:border-zinc-900 dark:border-zinc-700 dark:bg-zinc-900 dark:focus:border-zinc-300"
            />
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="submit"
              disabled={submitting}
              className="rounded bg-emerald-600 px-3 py-1 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {submitting ? "Sealing Cryptographically..." : "Seal & Store Note"}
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
        <p className="text-xs text-zinc-600 dark:text-zinc-400">Loading notes…</p>
      ) : !log || log.notes.length === 0 ? (
        <p className="text-xs text-zinc-600 dark:text-zinc-400 italic">No sealed notes recorded for this evidence.</p>
      ) : (
        <div className="space-y-3">
          {log.notes.map((n) => (
            <div
              key={n.id}
              className="rounded-lg border border-zinc-200/80 bg-white/70 p-3 dark:border-zinc-800 dark:bg-zinc-900/60 text-xs shadow-sm"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                  {n.author_username}{" "}
                  <span className="font-mono text-[10px] text-zinc-600 dark:text-zinc-400">
                    (Note #{n.sequence_no})
                  </span>
                </span>
                <span className="text-[10px] text-zinc-600 dark:text-zinc-400">
                  {new Date(n.created_at).toLocaleString()}
                </span>
              </div>

              <p className="mt-1.5 whitespace-pre-wrap text-zinc-800 dark:text-zinc-200">
                {n.content}
              </p>

              <div className="mt-2 border-t border-zinc-100 pt-1.5 font-mono text-[10px] text-zinc-600 dark:text-zinc-400 dark:border-zinc-800/60 space-y-0.5">
                <div>
                  <span className="text-zinc-600 dark:text-zinc-400">Content SHA-256:</span>{" "}
                  <span className="break-all">{n.note_sha256}</span>
                </div>
                <div>
                  <span className="text-zinc-600 dark:text-zinc-400">Seal Hash:</span>{" "}
                  <span className="break-all">{n.seal_hash}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

