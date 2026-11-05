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

  const inputClass =
    "w-full rounded-md border border-zinc-300 bg-white px-3 py-2 text-sm outline-none " +
    "focus-visible:border-zinc-900 focus-visible:ring-2 focus-visible:ring-zinc-900/20 " +
    "dark:border-zinc-700 dark:bg-zinc-900 dark:focus-visible:border-zinc-200 " +
    "dark:focus-visible:ring-zinc-200/20";

  return (
    <main className="flex flex-1 items-center justify-center px-4 py-12">
      <div className="w-full max-w-sm">
        <h1 className="text-xl font-semibold tracking-tight">ForensicVault</h1>
        <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
          Sign in to the evidence portal.
        </p>

        <form onSubmit={handleSubmit} noValidate className="mt-6 space-y-4">
          <div>
            <label htmlFor="username" className="mb-1 block text-sm font-medium">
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
            <label htmlFor="password" className="mb-1 block text-sm font-medium">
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
            <p role="alert" className="text-sm text-red-700 dark:text-red-400">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-md bg-zinc-900 px-3 py-2 text-sm font-medium text-white hover:bg-zinc-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-zinc-900 disabled:opacity-60 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-white dark:focus-visible:outline-zinc-100"
          >
            {submitting ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </div>
    </main>
  );
}
