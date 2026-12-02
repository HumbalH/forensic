"use client";

import { type FormEvent, useState } from "react";
import { ApiRequestError, login, navigateAcrossAuthBoundary } from "@/lib/api";

const MAX_PASSWORD_LENGTH = 256;
const USERNAME_PATTERN = /^[A-Za-z0-9._-]{3,64}$/;

function describeError(error: unknown): string {
  if (!(error instanceof ApiRequestError)) return "Something went wrong. Try again.";
  if (error.code === "RATE_LIMITED" && error.retryAfterSeconds) {
    const minutes = Math.ceil(error.retryAfterSeconds / 60);
    return `Too many attempts. Try again in about ${minutes} minute${minutes === 1 ? "" : "s"}.`;
  }
  if (error.code === "INTERNAL_ERROR" && error.requestId) {
    return `${error.message} Reference: ${error.requestId}`;
  }
  return error.message;
}

export default function LoginPage() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    const name = username.trim();
    if (!USERNAME_PATTERN.test(name) || !password || password.length > MAX_PASSWORD_LENGTH) {
      setError("Enter a valid username and password.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      await login(name, password);
      navigateAcrossAuthBoundary("/");
    } catch (caught) {
      setError(describeError(caught));
      setPassword("");
      setSubmitting(false);
    }
  }

  function setDemoCredentials(user: string, pass: string) {
    setUsername(user);
    setPassword(pass);
    setError(null);
  }

  const inputClass =
    "w-full rounded-lg border border-zinc-300 bg-white/80 px-3.5 py-2.5 text-sm " +
    "focus-visible:border-emerald-600 focus-visible:ring-2 focus-visible:ring-emerald-600/20 " +
    "dark:border-zinc-700/80 dark:bg-zinc-900/80 dark:text-zinc-100 dark:focus-visible:border-emerald-500 " +
    "dark:focus-visible:ring-emerald-500/20 transition-all";

  return (
    <main id="main" className="flex min-h-screen flex-1 items-center justify-center bg-zinc-50 px-4 py-12 dark:bg-[#0c0d0e]">
      <div className="w-full max-w-md rounded-2xl border border-zinc-200/80 bg-white/70 p-8 shadow-xl backdrop-blur-md dark:border-zinc-800/80 dark:bg-zinc-950/60">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-600 text-white font-bold text-base shadow-[0_0_16px_rgba(16,185,129,0.4)]">
            FV
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100">
              ForensicVault
            </h1>
            <p className="text-xs text-zinc-600 dark:text-zinc-400">
              Evidence Intake &amp; Chain-of-Custody Portal
            </p>
          </div>
        </div>

        {/* Demo Quick-Fill Buttons */}
        <div className="mt-6 rounded-xl border border-zinc-100 bg-zinc-50/70 p-3 dark:border-zinc-800/60 dark:bg-zinc-900/40">
          <span className="block text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
            Quick Sign-In (Demo Credentials):
          </span>
          <div className="mt-2 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setDemoCredentials("admin", "AdminPassword123!")}
              className="rounded-md border border-purple-200 bg-purple-50 px-2.5 py-1 text-xs font-semibold text-purple-700 hover:bg-purple-100 dark:border-purple-900/50 dark:bg-purple-950/40 dark:text-purple-300"
            >
              Admin
            </button>
            <button
              type="button"
              onClick={() => setDemoCredentials("analyst1", "AnalystPassword123!")}
              className="rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-xs font-semibold text-emerald-700 hover:bg-emerald-100 dark:border-emerald-900/50 dark:bg-emerald-950/40 dark:text-emerald-300"
            >
              Analyst
            </button>
            <button
              type="button"
              onClick={() => setDemoCredentials("viewer1", "ViewerPassword123!")}
              className="rounded-md border border-zinc-200 bg-zinc-100 px-2.5 py-1 text-xs font-semibold text-zinc-700 hover:bg-zinc-200 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
            >
              Viewer
            </button>
          </div>
        </div>

        <form onSubmit={handleSubmit} noValidate className="mt-6 space-y-4">
          <div>
            <label htmlFor="username" className="mb-1 block text-xs font-semibold text-zinc-700 dark:text-zinc-300">
              Username
            </label>
            <input
              id="username"
              name="username"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              required
              maxLength={64}
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              className={inputClass}
            />
          </div>
          <div>
            <label htmlFor="password" className="mb-1 block text-xs font-semibold text-zinc-700 dark:text-zinc-300">
              Password
            </label>
            <input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              maxLength={MAX_PASSWORD_LENGTH}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className={inputClass}
            />
          </div>

          {error && (
            <p role="alert" className="text-xs font-medium text-red-700 dark:text-red-400">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-xl bg-emerald-600 py-2.5 text-sm font-semibold text-white shadow-md hover:bg-emerald-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-600 disabled:opacity-60 transition-all cursor-pointer"
          >
            {submitting ? "Authenticating Session..." : "Sign In to Evidence Vault"}
          </button>
        </form>

        <p className="mt-6 text-center text-[11px] text-zinc-600 dark:text-zinc-400">
          Protected by Argon2id &middot; Cryptographic Hash Chaining &middot; Append-Only
        </p>
      </div>
    </main>
  );
}
