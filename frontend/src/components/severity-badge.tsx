import type { Assessment, Severity } from "@/lib/api";

// Each level has its own symbol and word as well as a colour, so the badge still
// reads correctly for colour-blind users and in greyscale prints.
const STYLES: Record<Severity, { symbol: string; label: string; className: string }> = {
  none: {
    symbol: "✓",
    label: "No issues",
    className:
      "border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200",
  },
  low: {
    symbol: "i",
    label: "Low",
    className:
      "border-sky-300 bg-sky-50 text-sky-900 dark:border-sky-800 dark:bg-sky-950/60 dark:text-sky-200",
  },
  medium: {
    symbol: "!",
    label: "Medium",
    className:
      "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-200",
  },
  high: {
    symbol: "!!",
    label: "High",
    className:
      "border-orange-300 bg-orange-50 text-orange-900 dark:border-orange-800 dark:bg-orange-950/60 dark:text-orange-200",
  },
  critical: {
    symbol: "✕",
    label: "Critical",
    className:
      "border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/60 dark:text-red-200",
  },
};

const NEUTRAL =
  "border-zinc-300 bg-zinc-50 text-zinc-800 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200";

// Items that are fine but unfinished get a neutral label instead of "No issues".
const PENDING_LABELS: Record<string, string> = {
  "evidence.not_verified": "Not verified",
  "evidence.uploading": "In progress",
};

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "none"];

export function severityLabel(severity: Severity): string {
  return STYLES[severity].label;
}

export function SeverityBadge({
  severity,
  rule,
  className = "",
}: {
  severity: Severity;
  rule?: string;
  className?: string;
}) {
  const pending = rule ? PENDING_LABELS[rule] : undefined;
  const style = STYLES[severity];
  return (
    <span
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
        pending ? NEUTRAL : style.className
      } ${className}`}
    >
      <span aria-hidden="true" className="font-bold">
        {pending ? "○" : style.symbol}
      </span>
      <span>
        <span className="sr-only">Severity: </span>
        {pending ?? style.label}
      </span>
    </span>
  );
}

export function AssessmentBadge({ assessment }: { assessment: Assessment }) {
  return <SeverityBadge severity={assessment.severity} rule={assessment.rule} />;
}
