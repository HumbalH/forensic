"use client";

import { useEffect, useState } from "react";

import { AuditPanel } from "@/components/audit-panel";
import {
  ApiRequestError,
  getSession,
  logout,
  navigateAcrossAuthBoundary,
  type SessionInfo,
} from "@/lib/api";

const ROLE_LABELS: Record<string, string> = {
  admin: "Administrator",
  analyst: "Operator / Analyst",
  viewer: "Restricted viewer",
};

export default function DashboardPage() {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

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
        <p role="status" className="text-sm text-zinc-600 dark:text-zinc-400">
          Loading…
        </p>
      </main>
    );
  }

  const { user } = session;
  const canReadAudit = user.permissions.includes("audit:read");

  return (
    <div className="flex flex-1 flex-col">
      <header className="border-b border-zinc-200 dark:border-zinc-800">
        <div className="mx-auto flex w-full max-w-5xl items-center justify-between gap-4 px-4 py-3">
          <span className="font-semibold tracking-tight">ForensicVault</span>
          <div className="flex items-center gap-4 text-sm">
            <span className="text-zinc-600 dark:text-zinc-400">
              {user.username} · {ROLE_LABELS[user.role] ?? user.role}
            </span>
            <button
              type="button"
              onClick={handleSignOut}
              className="rounded-md border border-zinc-300 px-3 py-1.5 font-medium hover:bg-zinc-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-zinc-900 dark:border-zinc-700 dark:hover:bg-zinc-800 dark:focus-visible:outline-zinc-100"
            >
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-5xl flex-1 space-y-8 px-4 py-8">
        <section aria-labelledby="access-heading">
          <h1 id="access-heading" className="text-lg font-semibold tracking-tight">
            Your access
          </h1>
          <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
            Case permissions apply only on cases you belong to. The server checks every request.
          </p>
          <ul className="mt-3 flex flex-wrap gap-2">
            {user.permissions.map((permission) => (
              <li
                key={permission}
                className="rounded-md bg-zinc-100 px-2 py-1 font-mono text-xs dark:bg-zinc-800"
              >
                {permission}
              </li>
            ))}
          </ul>
        </section>

        {canReadAudit ? (
          <AuditPanel />
        ) : (
          <p className="text-sm text-zinc-600 dark:text-zinc-400">
            Cases and evidence aren&apos;t available in the portal yet.
          </p>
        )}
      </main>
    </div>
  );
}
