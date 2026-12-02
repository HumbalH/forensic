"use client";

import { type FormEvent, useCallback, useEffect, useState } from "react";
import {
  addCaseMember,
  type CaseItem,
  createUser,
  getPolicyConfig,
  getPolicyHistory,
  listUsers,
  type PolicyConfig,
  type PolicyVersion,
  updatePolicyConfig,
  type UserItem,
} from "@/lib/api";
import { useConfirm } from "./confirm-dialog";

type Props = {
  csrfToken: string;
  cases: CaseItem[];
  onMembershipChanged: () => void;
};

const CARD =
  "rounded-xl border border-zinc-200/80 bg-white/50 p-5 shadow-sm dark:border-zinc-800/80 dark:bg-zinc-900/50";
const INPUT =
  "mt-1 w-full rounded border border-zinc-300 bg-white p-1.5 text-xs focus:border-zinc-900 dark:border-zinc-700 dark:bg-zinc-900 dark:focus:border-zinc-300";
const PRIMARY =
  "rounded bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50";
const LABEL = "block text-xs font-medium text-zinc-700 dark:text-zinc-300";

function message(err: unknown, fallback: string) {
  return err instanceof Error ? err.message : fallback;
}

function formatBytes(bytes: number) {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${(bytes / 1024).toFixed(0)} KB`;
}

export function AdminPanel({ csrfToken, cases, onMembershipChanged }: Props) {
  const [users, setUsers] = useState<UserItem[]>([]);
  const [usersError, setUsersError] = useState<string | null>(null);

  const reloadUsers = useCallback(() => {
    return listUsers()
      .then((items) => {
        setUsers(items);
        setUsersError(null);
      })
      .catch((err: unknown) => setUsersError(message(err, "Could not load users.")));
  }, []);

  useEffect(() => {
    reloadUsers();
  }, [reloadUsers]);

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <div className="space-y-6">
        <UsersSection
          users={users}
          error={usersError}
          csrfToken={csrfToken}
          onCreated={reloadUsers}
        />
        <MembershipSection
          users={users}
          cases={cases}
          csrfToken={csrfToken}
          onAdded={onMembershipChanged}
        />
      </div>
      <PolicySection csrfToken={csrfToken} />
    </div>
  );
}

function UsersSection({
  users,
  error,
  csrfToken,
  onCreated,
}: {
  users: UserItem[];
  error: string | null;
  csrfToken: string;
  onCreated: () => Promise<void>;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("analyst");
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const { confirm, dialog } = useConfirm();

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const confirmed = await confirm({
      title: "Create this account?",
      body: "The user signs in with this initial password. The password is stored as an Argon2id hash and is never written to the audit log.",
      details: [
        { label: "Username", value: username },
        { label: "Role", value: role },
      ],
      confirmLabel: "Create user",
    });
    if (!confirmed) return;
    setBusy(true);
    setFormError(null);
    setNotice(null);
    try {
      const created = await createUser({ username, password, role }, csrfToken);
      setNotice(`Created ${created.username} (${created.role}).`);
      setUsername("");
      setPassword("");
      await onCreated();
    } catch (err) {
      setFormError(message(err, "Could not create the user."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className={CARD} aria-labelledby="users-heading">
      {dialog}
      <h3 id="users-heading" className="text-sm font-semibold">
        User accounts
      </h3>
      <p className="mt-0.5 text-xs text-zinc-600 dark:text-zinc-400">
        Passwords need at least 12 characters and are stored as Argon2id hashes, never in
        the audit log.
      </p>

      {error && (
        <p role="alert" className="mt-2 text-xs text-red-700 dark:text-red-400">
          {error}
        </p>
      )}
      <table className="mt-3 w-full text-left text-xs">
        <thead className="text-zinc-600 dark:text-zinc-400">
          <tr>
            <th scope="col" className="py-1 font-medium">Username</th>
            <th scope="col" className="py-1 font-medium">Role</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
          {users.map((u) => (
            <tr key={u.id}>
              <td className="py-1.5 font-mono">{u.username}</td>
              <td className="py-1.5">{u.role}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <form onSubmit={handleSubmit} className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div>
          <label htmlFor="new-username" className={LABEL}>
            Username
          </label>
          <input
            id="new-username"
            value={username}
            onChange={(e) => setUsername(e.target.value.toLowerCase())}
            pattern="[a-z0-9._\-]{3,64}"
            required
            autoComplete="off"
            className={INPUT}
          />
        </div>
        <div>
          <label htmlFor="new-password" className={LABEL}>
            Initial password
          </label>
          <input
            id="new-password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            minLength={12}
            required
            autoComplete="new-password"
            className={INPUT}
          />
        </div>
        <div>
          <label htmlFor="new-role" className={LABEL}>
            Role
          </label>
          <select
            id="new-role"
            value={role}
            onChange={(e) => setRole(e.target.value)}
            className={INPUT}
          >
            <option value="analyst">analyst</option>
            <option value="viewer">viewer</option>
            <option value="admin">admin</option>
          </select>
        </div>
        <div className="flex items-center justify-between sm:col-span-3">
          <span className="text-xs" role="status">
            {formError && <span className="text-red-700 dark:text-red-400">{formError}</span>}
            {notice && <span className="text-emerald-700 dark:text-emerald-400">{notice}</span>}
          </span>
          <button type="submit" disabled={busy} className={PRIMARY}>
            {busy ? "Creating…" : "Create user"}
          </button>
        </div>
      </form>
    </section>
  );
}

function MembershipSection({
  users,
  cases,
  csrfToken,
  onAdded,
}: {
  users: UserItem[];
  cases: CaseItem[];
  csrfToken: string;
  onAdded: () => void;
}) {
  const [caseId, setCaseId] = useState("");
  const [userId, setUserId] = useState("");
  const [role, setRole] = useState<"analyst" | "viewer">("analyst");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const candidates = users.filter((u) => u.role !== "admin");
  const chosenUser = candidates.find((u) => u.id === userId);
  const chosenCase = cases.find((c) => c.id === caseId);

  const { confirm, dialog } = useConfirm();

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!chosenUser || !chosenCase) return;
    const confirmed = await confirm({
      title: "Add this case member?",
      body: `${chosenUser.username} will be able to see ${chosenCase.case_number}` +
        (role === "analyst" ? " and handle its evidence." : ", read-only."),
      details: [
        { label: "Case", value: `${chosenCase.case_number} · ${chosenCase.title}` },
        { label: "User", value: `${chosenUser.username} (${chosenUser.role} account)` },
        { label: "Case role", value: role },
      ],
      confirmLabel: "Add to case",
    });
    if (!confirmed) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await addCaseMember(caseId, userId, role, csrfToken);
      setNotice(`${chosenUser.username} is now ${role} on ${chosenCase.case_number}.`);
      onAdded();
    } catch (err) {
      setError(message(err, "Could not add the member."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className={CARD} aria-labelledby="members-heading">
      {dialog}
      <h3 id="members-heading" className="text-sm font-semibold">
        Case membership
      </h3>
      <p className="mt-0.5 text-xs text-zinc-600 dark:text-zinc-400">
        Analysts and viewers only see cases they belong to. A viewer account can only be a viewer.
      </p>
      <form onSubmit={handleSubmit} className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div>
          <label htmlFor="member-case" className={LABEL}>
            Case
          </label>
          <select
            id="member-case"
            value={caseId}
            onChange={(e) => setCaseId(e.target.value)}
            required
            className={INPUT}
          >
            <option value="">Select…</option>
            {cases.map((c) => (
              <option key={c.id} value={c.id}>
                {c.case_number}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="member-user" className={LABEL}>
            User
          </label>
          <select
            id="member-user"
            value={userId}
            onChange={(e) => {
              setUserId(e.target.value);
              const picked = candidates.find((u) => u.id === e.target.value);
              if (picked?.role === "viewer") setRole("viewer");
            }}
            required
            className={INPUT}
          >
            <option value="">Select…</option>
            {candidates.map((u) => (
              <option key={u.id} value={u.id}>
                {u.username} ({u.role})
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="member-role" className={LABEL}>
            Case role
          </label>
          <select
            id="member-role"
            value={role}
            onChange={(e) => setRole(e.target.value as "analyst" | "viewer")}
            className={INPUT}
          >
            <option value="analyst" disabled={chosenUser?.role === "viewer"}>
              analyst
            </option>
            <option value="viewer">viewer</option>
          </select>
        </div>
        <div className="flex items-center justify-between sm:col-span-3">
          <span className="text-xs" role="status">
            {error && <span className="text-red-700 dark:text-red-400">{error}</span>}
            {notice && <span className="text-emerald-700 dark:text-emerald-400">{notice}</span>}
          </span>
          <button type="submit" disabled={busy || !chosenUser || !chosenCase} className={PRIMARY}>
            {busy ? "Adding…" : "Add to case"}
          </button>
        </div>
      </form>
    </section>
  );
}

function PolicySection({ csrfToken }: { csrfToken: string }) {
  const [config, setConfig] = useState<PolicyConfig | null>(null);
  const [history, setHistory] = useState<PolicyVersion[]>([]);
  const [maxMb, setMaxMb] = useState("");
  const [allowed, setAllowed] = useState<string[]>([]);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const reload = useCallback(() => {
    return Promise.all([getPolicyConfig(), getPolicyHistory()])
      .then(([current, versions]) => {
        setConfig(current);
        setHistory(versions);
        setMaxMb(String(+(current.max_upload_bytes / 1024 ** 2).toFixed(3)));
        setAllowed(current.allowed_extensions);
      })
      .catch((err: unknown) => setError(message(err, "Could not load the policy.")));
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  function toggle(ext: string) {
    setAllowed((current) =>
      current.includes(ext) ? current.filter((e) => e !== ext) : [...current, ext].sort(),
    );
  }

  const { confirm, dialog } = useConfirm();

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!config) return;
    const bytes = Math.round(Number(maxMb) * 1024 ** 2);
    if (!Number.isFinite(bytes) || bytes <= 0) {
      setError("Enter a size in MB.");
      return;
    }
    const confirmed = await confirm({
      title: `Save intake policy version ${config.version + 1}?`,
      body: "This applies to every new upload and is recorded in the audit log.",
      details: [
        {
          label: "Maximum upload size",
          value: `${formatBytes(config.max_upload_bytes)} → ${formatBytes(bytes)}`,
        },
        { label: "Allowed file types", value: allowed.join(", ") },
        { label: "Reason", value: reason.trim() },
      ],
      confirmLabel: `Save version ${config.version + 1}`,
    });
    if (!confirmed) return;

    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const saved = await updatePolicyConfig(
        {
          max_upload_bytes: bytes,
          allowed_extensions: allowed,
          reason: reason.trim(),
          expected_version: config.version,
        },
        csrfToken,
      );
      setNotice(`Saved as version ${saved.version}.`);
      setReason("");
      await reload();
    } catch (err) {
      setError(message(err, "Could not save the policy."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className={CARD} aria-labelledby="policy-heading">
      {dialog}
      <h3 id="policy-heading" className="text-sm font-semibold">
        Intake policy
      </h3>
      <p className="mt-0.5 text-xs text-zinc-600 dark:text-zinc-400">
        Every upload records the policy version that accepted or rejected it. Types can only be
        chosen from those the engine has a content check for.
      </p>

      {config && (
        <p className="mt-3 text-xs">
          Current version <strong className="font-mono">{config.version}</strong>
          {config.version === 0
            ? " (built-in defaults)"
            : ` by ${config.changed_by} on ${new Date(config.changed_at ?? "").toLocaleString()}`}
        </p>
      )}

      <form onSubmit={handleSubmit} className="mt-3 space-y-3">
        <div>
          <label htmlFor="policy-max" className={LABEL}>
            Maximum upload size (MB)
          </label>
          <input
            id="policy-max"
            type="number"
            min="0.001"
            max="2048"
            step="any"
            value={maxMb}
            onChange={(e) => setMaxMb(e.target.value)}
            required
            className={INPUT}
          />
        </div>
        <fieldset>
          <legend className={LABEL}>Allowed file types</legend>
          <div className="mt-1 flex flex-wrap gap-2">
            {config?.known_extensions.map((ext) => (
              <label
                key={ext}
                className="flex items-center gap-1 rounded border border-zinc-200 px-2 py-1 font-mono text-xs dark:border-zinc-700"
              >
                <input
                  type="checkbox"
                  checked={allowed.includes(ext)}
                  onChange={() => toggle(ext)}
                />
                {ext}
              </label>
            ))}
          </div>
        </fieldset>
        <div>
          <label htmlFor="policy-reason" className={LABEL}>
            Reason for change
          </label>
          <input
            id="policy-reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            minLength={3}
            maxLength={500}
            required
            placeholder="e.g. Lab only accepts packet captures for this engagement"
            className={INPUT}
          />
        </div>
        <div className="flex items-center justify-between">
          <span className="text-xs" role="status">
            {error && <span className="text-red-700 dark:text-red-400">{error}</span>}
            {notice && <span className="text-emerald-700 dark:text-emerald-400">{notice}</span>}
          </span>
          <button type="submit" disabled={busy || !config || allowed.length === 0} className={PRIMARY}>
            {busy ? "Saving…" : "Save new version"}
          </button>
        </div>
      </form>

      <h4 className="mt-6 text-xs font-semibold uppercase tracking-wider text-zinc-600 dark:text-zinc-400">
        Version history
      </h4>
      {history.length === 0 ? (
        <p className="mt-2 text-xs text-zinc-600 dark:text-zinc-400">No changes yet. The built-in defaults apply.</p>
      ) : (
        <ol className="mt-2 space-y-2">
          {history.map((v) => (
            <li key={v.version} className="rounded border border-zinc-200 p-2 text-xs dark:border-zinc-800">
              <div className="flex justify-between">
                <span className="font-mono font-semibold">v{v.version}</span>
                <span className="text-zinc-600 dark:text-zinc-400">
                  {v.changed_by} · {new Date(v.changed_at).toLocaleString()}
                </span>
              </div>
              <div className="mt-1 text-zinc-700 dark:text-zinc-300">
                {formatBytes(v.max_upload_bytes)} · {v.allowed_extensions.join(" ")}
              </div>
              <div className="mt-0.5 italic text-zinc-600 dark:text-zinc-400">{v.reason}</div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
