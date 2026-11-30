"use client";

import { useCallback, useEffect, useState } from "react";
import { AdminPanel } from "@/components/admin-panel";
import { AuditPanel } from "@/components/audit-panel";
import { CaseSelector } from "@/components/case-selector";
import { EvidenceDetail } from "@/components/evidence-detail";
import { EvidenceIntake } from "@/components/evidence-intake";
import {
  ApiRequestError,
  type CaseDetail as CaseDetailType,
  type CaseItem,
  type EvidenceItem,
  getCase,
  getSession,
  listCases,
  listEvidence,
  logout,
  navigateAcrossAuthBoundary,
  reportUrl,
  type SessionInfo,
} from "@/lib/api";

const ROLE_BADGES: Record<string, { label: string; class: string }> = {
  admin: {
    label: "Administrator",
    class: "bg-purple-100 text-purple-800 dark:bg-purple-950/60 dark:text-purple-300 border-purple-200 dark:border-purple-800",
  },
  analyst: {
    label: "Forensic Analyst",
    class: "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800",
  },
  viewer: {
    label: "Restricted Viewer",
    class: "bg-zinc-100 text-zinc-800 dark:bg-zinc-800 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700",
  },
};

export default function DashboardPage() {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Cases & Evidence State
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [currentCase, setCurrentCase] = useState<CaseDetailType | null>(null);
  const [evidenceList, setEvidenceList] = useState<EvidenceItem[]>([]);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);
  const [evidenceQuery, setEvidenceQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | EvidenceItem["status"]>("all");

  const [activeTab, setActiveTab] = useState<"evidence" | "audit" | "admin">("evidence");

  useEffect(() => {
    let cancelled = false;
    getSession()
      .then((info) => {
        if (!cancelled) setSession(info);
      })
      .catch((caught: unknown) => {
        if (cancelled) return;
        if (caught instanceof ApiRequestError && caught.code === "AUTH_REQUIRED") {
          navigateAcrossAuthBoundary("/login");
        } else {
          setError(caught instanceof Error ? caught.message : "Something went wrong.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const refreshCases = useCallback(async () => {
    try {
      const items = await listCases();
      setCases(items);
      setSelectedCaseId((current) => current ?? items[0]?.id ?? null);
    } catch (err) {
      console.error("Could not load cases", err);
    }
  }, []);

  const refreshCaseDetail = useCallback(async () => {
    if (!selectedCaseId) return;
    try {
      setCurrentCase(await getCase(selectedCaseId));
    } catch {
      setCurrentCase(null);
    }
  }, [selectedCaseId]);

  const refreshEvidence = useCallback(async () => {
    if (!selectedCaseId) return;
    try {
      const items = await listEvidence(selectedCaseId);
      setEvidenceList(items);
      setSelectedEvidenceId((current) =>
        current && items.some((e) => e.id === current) ? current : (items[0]?.id ?? null),
      );
    } catch {
      setEvidenceList([]);
    }
  }, [selectedCaseId]);

  useEffect(() => {
    if (!session) return;
    let cancelled = false;
    listCases()
      .then((items) => {
        if (cancelled) return;
        setCases(items);
        setSelectedCaseId((current) => current ?? items[0]?.id ?? null);
      })
      .catch((err: unknown) => console.error("Could not load cases", err));
    return () => {
      cancelled = true;
    };
  }, [session]);

  // Load the selected case's details and evidence.
  useEffect(() => {
    if (!selectedCaseId) return;
    let cancelled = false;
    Promise.allSettled([getCase(selectedCaseId), listEvidence(selectedCaseId)]).then(
      ([detail, items]) => {
        if (cancelled) return;
        setCurrentCase(detail.status === "fulfilled" ? detail.value : null);
        const list = items.status === "fulfilled" ? items.value : [];
        setEvidenceList(list);
        setSelectedEvidenceId((current) =>
          current && list.some((e) => e.id === current) ? current : (list[0]?.id ?? null),
        );
      },
    );
    return () => {
      cancelled = true;
    };
  }, [selectedCaseId]);

  // Other users change things this page has already loaded: an admin adds a member,
  // another analyst hands evidence back. Re-fetch when the user returns to the
  // window so the recipient list and custodian are not stale. A failed refresh
  // keeps what is on screen rather than blanking it.
  useEffect(() => {
    if (!session) return;
    function handleFocus() {
      if (document.visibilityState !== "visible") return;
      void refreshCases();
      if (!selectedCaseId) return;
      getCase(selectedCaseId).then(
        (detail) => setCurrentCase((current) => (current && current.id !== detail.id ? current : detail)),
        () => {},
      );
      listEvidence(selectedCaseId).then((list) => {
        setEvidenceList(list);
        setSelectedEvidenceId((current) =>
          current && list.some((e) => e.id === current) ? current : (list[0]?.id ?? null),
        );
      }, () => {});
    }
    window.addEventListener("focus", handleFocus);
    document.addEventListener("visibilitychange", handleFocus);
    return () => {
      window.removeEventListener("focus", handleFocus);
      document.removeEventListener("visibilitychange", handleFocus);
    };
  }, [session, selectedCaseId, refreshCases]);

  async function handleSignOut() {
    if (!session) return;
    try {
      await logout(session.csrf_token);
      navigateAcrossAuthBoundary("/login");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not sign out.");
    }
  }

  if (error) {
    return (
      <main className="flex flex-1 items-center justify-center px-4">
        <p role="alert" className="text-sm text-red-700 dark:text-red-400">
          {error}
        </p>
      </main>
    );
  }

  if (!session) {
    return (
      <main className="flex flex-1 items-center justify-center px-4">
        <div className="flex items-center gap-2 text-sm text-zinc-500">
          <span className="h-4 w-4 animate-spin rounded-full border-2 border-emerald-500 border-t-transparent"></span>
          <span>Loading ForensicVault Environment…</span>
        </div>
      </main>
    );
  }

  const { user, csrf_token } = session;
  const canReadAudit = user.permissions.includes("audit:read");
  const canCreateCase = user.permissions.includes("case:create");
  const canUploadEvidence = user.permissions.includes("evidence:upload");
  const canVerifyEvidence = user.permissions.includes("evidence:verify");
  const canReadNotes = user.permissions.includes("note:read");
  const canSealNotes = user.permissions.includes("note:seal");
  const canExportReport = user.permissions.includes("report:export");
  const canAdminister =
    user.permissions.includes("user:manage") || user.permissions.includes("config:manage");

  const selectedEvidence = evidenceList.find((e) => e.id === selectedEvidenceId) || null;
  const query = evidenceQuery.trim().toLowerCase();
  const visibleEvidence = evidenceList.filter(
    (ev) =>
      (statusFilter === "all" || ev.status === statusFilter) &&
      (!query ||
        ev.original_filename.toLowerCase().includes(query) ||
        (ev.sha256 ?? "").startsWith(query)),
  );
  const roleBadge = ROLE_BADGES[user.role] || {
    label: user.role,
    class: "bg-zinc-100 text-zinc-800",
  };

  return (
    <div className="flex min-h-screen flex-col bg-zinc-50 text-zinc-900 selection:bg-emerald-500/20 selection:text-emerald-900 dark:bg-[#0c0d0e] dark:text-zinc-100 dark:selection:text-emerald-200">
      {/* Top Header */}
      <header className="sticky top-0 z-30 border-b border-zinc-200/80 bg-white/80 backdrop-blur-md dark:border-zinc-800/80 dark:bg-[#0c0d0e]/80">
        <div className="mx-auto flex w-full max-w-7xl items-center justify-between gap-4 px-6 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-600 text-white font-bold text-sm shadow-[0_0_12px_rgba(16,185,129,0.4)]">
              FV
            </div>
            <div>
              <span className="font-bold tracking-tight text-sm text-zinc-900 dark:text-zinc-100">
                ForensicVault
              </span>
              <span className="ml-2 font-mono text-[10px] text-zinc-400">
                PORTAL v2026.1
              </span>
            </div>
          </div>

          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <span
                className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${roleBadge.class}`}
              >
                {roleBadge.label}
              </span>
              <span className="text-xs text-zinc-500 font-mono">
                {user.username}
              </span>
            </div>
            <button
              type="button"
              onClick={handleSignOut}
              className="rounded-lg border border-zinc-200 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 shadow-sm hover:bg-zinc-100 focus-visible:outline-2 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300 dark:hover:bg-zinc-800"
            >
              Sign out
            </button>
          </div>
        </div>
      </header>

      {/* Main Content Area */}
      <main className="mx-auto w-full max-w-7xl flex-1 space-y-6 px-6 py-6">
        {/* Navigation Tabs */}
        <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800">
          <div className="flex gap-4">
            <button
              type="button"
              onClick={() => setActiveTab("evidence")}
              className={`border-b-2 pb-2.5 text-xs font-semibold uppercase tracking-wider transition-all ${
                activeTab === "evidence"
                  ? "border-emerald-500 text-emerald-600 dark:text-emerald-400"
                  : "border-transparent text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300"
              }`}
            >
              Investigations &amp; Evidence
            </button>
            {canReadAudit && (
              <button
                type="button"
                onClick={() => setActiveTab("audit")}
                className={`border-b-2 pb-2.5 text-xs font-semibold uppercase tracking-wider transition-all ${
                  activeTab === "audit"
                    ? "border-emerald-500 text-emerald-600 dark:text-emerald-400"
                    : "border-transparent text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300"
                }`}
              >
                System Audit Trail (FR-6)
              </button>
            )}
            {canAdminister && (
              <button
                type="button"
                onClick={() => setActiveTab("admin")}
                className={`border-b-2 pb-2.5 text-xs font-semibold uppercase tracking-wider transition-all ${
                  activeTab === "admin"
                    ? "border-emerald-500 text-emerald-600 dark:text-emerald-400"
                    : "border-transparent text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300"
                }`}
              >
                Administration
              </button>
            )}
          </div>

          <div className="pb-2 text-[11px] text-zinc-400">
            Enforced by Server-Side RBAC &middot; Zero Client Trusts
          </div>
        </div>

        {activeTab === "evidence" ? (
          <div className="space-y-6">
            {/* Case Selector Banner */}
            <CaseSelector
              cases={cases}
              selectedCaseId={selectedCaseId}
              onSelectCase={(id) => {
                setSelectedCaseId(id);
                setSelectedEvidenceId(null);
              }}
              canCreateCase={canCreateCase}
              csrfToken={csrf_token}
              onCaseCreated={refreshCases}
            />

            {currentCase ? (
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                {/* Left Column: Evidence List & Upload */}
                <div className="space-y-6 lg:col-span-5">
                  {/* Case Summary Card */}
                  <div className="rounded-xl border border-zinc-200/80 bg-white/50 p-5 shadow-sm backdrop-blur dark:border-zinc-800/80 dark:bg-zinc-900/50">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-bold text-emerald-600 dark:text-emerald-400">
                        {currentCase.case_number}
                      </span>
                      {canExportReport && (
                        <div className="flex gap-2">
                          {(["html", "pdf", "json"] as const).map((format) => (
                            <a
                              key={format}
                              href={reportUrl(currentCase.id, format)}
                              target="_blank"
                              rel="noopener noreferrer"
                              className={
                                format === "html"
                                  ? "inline-flex items-center rounded-md bg-zinc-900 px-2.5 py-1 text-[11px] font-semibold text-white shadow hover:bg-zinc-800 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-200"
                                  : "inline-flex items-center rounded-md border border-zinc-300 bg-white px-2.5 py-1 text-[11px] font-medium text-zinc-700 shadow-sm hover:bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200 dark:hover:bg-zinc-700"
                              }
                            >
                              {format === "html" ? "Report" : format.toUpperCase()}
                            </a>
                          ))}
                        </div>
                      )}
                    </div>

                    <h2 className="mt-1 text-base font-bold text-zinc-900 dark:text-zinc-100">
                      {currentCase.title}
                    </h2>

                    <div className="mt-3 flex flex-wrap gap-1.5">
                      <span className="text-[11px] font-medium text-zinc-500">
                        Assigned Members:
                      </span>
                      {currentCase.members.map((m) => (
                        <span
                          key={m.user_id}
                          className="rounded-full bg-zinc-100 px-2 py-0.5 text-[10px] font-mono font-medium text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
                        >
                          {m.username} ({m.role})
                        </span>
                      ))}
                    </div>
                  </div>

                  {/* Secure Intake Uploader (FR-2 & FR-3) */}
                  {canUploadEvidence && (
                    <EvidenceIntake
                      caseId={currentCase.id}
                      csrfToken={csrf_token}
                      onUploaded={refreshEvidence}
                    />
                  )}

                  {/* Evidence Items List */}
                  <div className="rounded-xl border border-zinc-200/80 bg-white/50 p-5 shadow-sm backdrop-blur dark:border-zinc-800/80 dark:bg-zinc-900/50">
                    <h3 className="text-sm font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
                      Case Evidence Locker ({visibleEvidence.length}
                      {visibleEvidence.length !== evidenceList.length && ` of ${evidenceList.length}`})
                    </h3>

                    <div className="mt-3 flex gap-2">
                      <label htmlFor="evidence-search" className="sr-only">
                        Search evidence by name or SHA-256 prefix
                      </label>
                      <input
                        id="evidence-search"
                        type="search"
                        value={evidenceQuery}
                        onChange={(e) => setEvidenceQuery(e.target.value)}
                        placeholder="Filter by name or SHA-256 prefix"
                        className="min-w-0 flex-1 rounded border border-zinc-300 bg-white px-2 py-1 text-xs outline-none focus:border-zinc-900 dark:border-zinc-700 dark:bg-zinc-900"
                      />
                      <label htmlFor="evidence-status" className="sr-only">
                        Filter by status
                      </label>
                      <select
                        id="evidence-status"
                        value={statusFilter}
                        onChange={(e) => setStatusFilter(e.target.value as typeof statusFilter)}
                        className="rounded border border-zinc-300 bg-white px-2 py-1 text-xs dark:border-zinc-700 dark:bg-zinc-900"
                      >
                        <option value="all">All statuses</option>
                        <option value="sealed">Sealed</option>
                        <option value="uploading">Uploading</option>
                        <option value="rejected">Rejected</option>
                      </select>
                    </div>

                    <div className="mt-3 divide-y divide-zinc-100 dark:divide-zinc-800/60">
                      {visibleEvidence.length === 0 ? (
                        <p className="py-4 text-xs text-zinc-500 italic">
                          {evidenceList.length === 0
                            ? "No evidence has been taken in for this case yet."
                            : "No evidence matches the filter."}
                        </p>
                      ) : (
                        visibleEvidence.map((ev) => {
                          const isSelected = ev.id === selectedEvidenceId;
                          return (
                            <button
                              key={ev.id}
                              type="button"
                              onClick={() => setSelectedEvidenceId(ev.id)}
                              className={`w-full py-3 text-left transition-colors flex items-center justify-between ${
                                isSelected ? "opacity-100" : "opacity-80 hover:opacity-100"
                              }`}
                            >
                              <div>
                                <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                                  {ev.original_filename}
                                </div>
                                <div className="mt-0.5 font-mono text-[10px] text-zinc-500">
                                  {(ev.declared_size_bytes / 1024).toFixed(1)} KB &middot; {ev.media_type}
                                </div>
                                {ev.status === "rejected" && ev.rejection_rule && (
                                  <div className="mt-0.5 font-mono text-[10px] text-red-600 dark:text-red-400">
                                    {ev.rejection_rule}
                                  </div>
                                )}
                              </div>
                              <span
                                className={`rounded-full px-2 py-0.5 text-[9px] font-bold uppercase tracking-wider ${
                                  ev.status === "sealed"
                                    ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
                                    : ev.status === "rejected"
                                      ? "bg-red-100 text-red-800 dark:bg-red-950/60 dark:text-red-300"
                                      : "bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300"
                                }`}
                              >
                                {ev.status}
                              </span>
                            </button>
                          );
                        })
                      )}
                    </div>
                  </div>
                </div>

                {/* Right Column: Detailed Evidence & Custody / Notes Viewer */}
                <div className="lg:col-span-7">
                  {selectedEvidence ? (
                    <EvidenceDetail
                      key={selectedEvidence.id}
                      evidence={selectedEvidence}
                      caseId={currentCase.id}
                      currentUserId={user.id}
                      onCustodyChanged={refreshEvidence}
                      canVerify={canVerifyEvidence}
                      canReadNotes={canReadNotes}
                      canSealNotes={canSealNotes}
                      csrfToken={csrf_token}
                      caseMembers={currentCase.members}
                    />
                  ) : (
                    <div className="flex h-64 items-center justify-center rounded-xl border border-dashed border-zinc-200 dark:border-zinc-800 text-xs text-zinc-400">
                      Select an evidence item to review custody and sealed notes.
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="flex h-64 items-center justify-center rounded-xl border border-dashed border-zinc-200 dark:border-zinc-800 text-xs text-zinc-400">
                {cases.length === 0
                  ? "Create a case to start your digital investigation."
                  : "Select an investigation case above."}
              </div>
            )}
          </div>
        ) : activeTab === "audit" ? (
          /* System Audit Trail (FR-6) */
          <div className="space-y-4">
            <AuditPanel />
          </div>
        ) : (
          <AdminPanel
            csrfToken={csrf_token}
            cases={cases}
            onMembershipChanged={() => {
              refreshCases();
              refreshCaseDetail();
            }}
          />
        )}
      </main>
    </div>
  );
}
