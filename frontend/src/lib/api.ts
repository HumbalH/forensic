// Client for the FastAPI service. The UI only uses this for display: every access
// decision is made again on the server.

export type SessionInfo = {
  user: { username: string; role: string; permissions: string[] };
  csrf_token: string;
  expires_at: string | null;
};

export type AuditEntry = {
  sequence_no: number;
  occurred_at: string;
  actor_role: string | null;
  action: string;
  outcome: "success" | "denied" | "failure";
  target_type: string | null;
  target_id: string | null;
  rule: string | null;
  policy_version: string | null;
  entry_hash: string;
};

export type ChainVerification = {
  ok: boolean;
  rule: string;
  reason: string;
  entries_checked: number;
};

export class ApiRequestError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
    readonly requestId: string | null = null,
    readonly retryAfterSeconds: number | null = null,
  ) {
    super(message);
    this.name = "ApiRequestError";
  }
}

const UNREACHABLE = "The server can't be reached right now. Try again shortly.";

async function request<T>(
  path: string,
  options: { method?: string; body?: unknown; csrfToken?: string } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.csrfToken) headers["X-CSRF-Token"] = options.csrfToken;

  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method: options.method ?? "GET",
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      cache: "no-store",
    });
  } catch {
    throw new ApiRequestError("NETWORK_ERROR", UNREACHABLE, 0);
  }

  if (response.status === 204) return undefined as T;

  // The proxy answers with non-JSON when the API itself is down.
  const data = await response.json().catch(() => null);
  if (response.ok && data !== null) return data as T;

  const error = data?.error;
  if (!error) throw new ApiRequestError("SERVICE_UNAVAILABLE", UNREACHABLE, response.status);

  const retryAfter = Number(response.headers.get("Retry-After"));
  throw new ApiRequestError(
    error.code,
    error.message,
    response.status,
    error.request_id ?? null,
    Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : null,
  );
}

export function login(username: string, password: string): Promise<SessionInfo> {
  return request("/auth/login", { method: "POST", body: { username, password } });
}

export function getSession(): Promise<SessionInfo> {
  return request("/auth/me");
}

export function logout(csrfToken: string): Promise<void> {
  return request("/auth/logout", { method: "POST", csrfToken });
}

export function listAuditEvents(params: {
  limit: number;
  beforeSequence?: number;
  action?: string;
}): Promise<AuditEntry[]> {
  const query = new URLSearchParams({ limit: String(params.limit) });
  if (params.beforeSequence) query.set("before_sequence", String(params.beforeSequence));
  if (params.action) query.set("action", params.action);
  return request(`/audit/events?${query}`);
}

export function verifyAuditChain(): Promise<ChainVerification> {
  return request("/audit/verify");
}

// Next keeps pages alive in hidden <Activity> trees across client-side navigation,
// including their React state. When the signed-in user changes, a full page load is
// the only way to be sure nothing from the previous user stays in browser memory.
export function navigateAcrossAuthBoundary(path: "/" | "/login"): void {
  window.location.replace(path);
}
