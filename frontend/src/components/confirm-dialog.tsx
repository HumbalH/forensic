"use client";

import { type ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";

export type ConfirmOptions = {
  title: string;
  body?: ReactNode;
  // Shown as a label/value list so the user can check exactly what they are agreeing to.
  details?: { label: string; value: ReactNode }[];
  confirmLabel: string;
  cancelLabel?: string;
  // Marks actions that are written into a hash chain and can never be reversed.
  permanent?: boolean;
};

type Request = ConfirmOptions & { resolve: (confirmed: boolean) => void };

/**
 * In-app replacement for window.confirm. Usage:
 *
 *   const { confirm, dialog } = useConfirm();
 *   if (!(await confirm({ title: "…", confirmLabel: "…" }))) return;
 *   …
 *   return <>{…}{dialog}</>;
 */
export function useConfirm() {
  const [request, setRequest] = useState<Request | null>(null);

  const confirm = useCallback(
    (options: ConfirmOptions) =>
      new Promise<boolean>((resolve) => setRequest({ ...options, resolve })),
    [],
  );

  const dialog = request ? (
    <ConfirmDialog
      {...request}
      onDone={(confirmed) => {
        request.resolve(confirmed);
        setRequest(null);
      }}
    />
  ) : null;

  return { confirm, dialog };
}

/**
 * Built on the native <dialog> element opened with showModal(), so the browser traps
 * focus inside it, makes the page behind it inert, closes it on Escape and returns
 * focus to the button that opened it. A click on the backdrop deliberately does nothing:
 * these confirm permanent actions, so dismissing one takes Cancel or Escape.
 */
function ConfirmDialog({
  title,
  body,
  details,
  confirmLabel,
  cancelLabel = "Cancel",
  permanent = false,
  onDone,
}: ConfirmOptions & { onDone: (confirmed: boolean) => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const bodyId = useId();

  useEffect(() => {
    const element = ref.current;
    // No cleanup: unmounting removes the element, which also removes it from the top
    // layer. Closing here would fire a "close" event that reads as a cancel when React
    // re-runs this effect in development.
    if (element && !element.open) {
      element.returnValue = "";
      element.showModal();
    }
  }, []);

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      aria-describedby={body ? bodyId : undefined}
      // Fires for every way of closing: either button, or Escape (which leaves
      // returnValue empty and so counts as a cancel).
      onClose={() => onDone(ref.current?.returnValue === "confirm")}
      className="m-auto w-[calc(100%-2rem)] max-w-md rounded-xl border border-zinc-200 bg-white p-0 text-zinc-900 shadow-2xl backdrop:bg-zinc-950/60 backdrop:backdrop-blur-sm dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-100"
    >
      <form method="dialog" className="p-5">
        <div className="flex flex-wrap items-center gap-2">
          <h2 id={titleId} className="text-sm font-semibold tracking-tight">
            {title}
          </h2>
          {permanent && (
            <span className="rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-amber-900 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-200">
              Permanent
            </span>
          )}
        </div>

        {body && (
          <p id={bodyId} className="mt-2 text-xs leading-relaxed text-zinc-600 dark:text-zinc-400">
            {body}
          </p>
        )}

        {details && details.length > 0 && (
          <dl className="mt-4 space-y-2 rounded-lg border border-zinc-200 bg-zinc-50 p-3 text-xs dark:border-zinc-800 dark:bg-zinc-950/50">
            {details.map((row) => (
              <div key={row.label}>
                <dt className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">{row.label}</dt>
                <dd className="mt-0.5 max-h-40 overflow-y-auto whitespace-pre-wrap break-words text-zinc-900 dark:text-zinc-100">
                  {row.value}
                </dd>
              </div>
            ))}
          </dl>
        )}

        <div className="mt-5 flex justify-end gap-2">
          {/* showModal() focuses the first focusable element, so focus starts on Cancel
              and pressing Enter by reflex never commits anything. */}
          <button
            type="submit"
            value="cancel"
            className="rounded-md border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 shadow-sm hover:bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200 dark:hover:bg-zinc-700"
          >
            {cancelLabel}
          </button>
          <button
            type="submit"
            value="confirm"
            className="rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm hover:bg-emerald-500"
          >
            {confirmLabel}
          </button>
        </div>
      </form>
    </dialog>
  );
}
