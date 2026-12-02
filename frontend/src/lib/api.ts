// Client for the FastAPI service. The UI only uses this for display: every access
// decision is made again on the server.

export type SessionInfo = {
  user: { id: string; username: string; role: string; permissions: string[] };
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

export type CaseItem = {
  id: string;
  case_number: string;
  title: string;
  status: string;
  created_by: string;
  created_at: string;
};

export type CaseMember = {
  case_id: string;
  user_id: string;
  username: string;
  role: string;
};

export type CaseDetail = CaseItem & {
  members: CaseMember[];
};

export type Severity = "none" | "low" | "medium" | "high" | "critical";
export type Confidence = "certain" | "high" | "low";

// How serious an item's current state is and what to do about it. The server
// derives it from fixed rules (backend/security_engine/assessment.py).
export type Assessment = {
  rule: string;
  severity: Severity;
  confidence: Confidence;
  recommended_action: string;
  basis: "verification" | "status";
};

export type VerificationSummary = {
  id: string;
  ok: boolean;
  rule: string;
  severity: Severity;
  verified_at: string;
  verified_by_username: string;
};

export type EvidenceItem = {
  id: string;
  case_id: string;
  original_filename: string;
  media_type: string;
  declared_size_bytes: number;
  chunk_size_bytes: number;
  total_chunks: number;
  status: "uploading" | "sealed" | "rejected";
  sha256: string | null;
  current_custodian_id: string;
  uploaded_by: string;
  created_at: string;
  sealed_at: string | null;
  rejection_rule?: string | null;
  rejection_reason?: string | null;
  assessment?: Assessment | null;
  last_verification?: VerificationSummary | null;
};

export type CustodyEvent = {
  id: string;
  evidence_id: string;
  sequence_no: number;
  event_type: "intake" | "transfer" | "checkout" | "return" | "release";
  from_user_id: string | null;
  to_user_id: string;
  reason: string;
  evidence_sha256: string;
  previous_hash: string | null;
  event_hash: string;
  recorded_by: string;
  occurred_at: string;
};

export type CustodyLog = {
  chain_intact: boolean;
  chain_rule: string;
  events: CustodyEvent[];
};

export type SealedNote = {
  id: string;
  evidence_id: string;
  sequence_no: number;
  author_id: string;
  author_username: string;
  content: string;
  note_sha256: string;
  previous_hash: string | null;
  seal_hash: string;
  created_at: string;
};

export type SealedNotesLog = {
  chain_intact: boolean;
  chain_rule: string;
  notes: SealedNote[];
};

export type VerificationCheck = { ok: boolean; rule: string; reason: string };

export type ManifestChunk = { index: number; size_bytes: number; sha256: string };

export type EvidenceManifest = {
  evidence_id: string;
  manifest_sha256: string;
  manifest_ok: boolean;
  rule: string;
  reason: string;
  manifest: {
    file_sha256: string;
    original_filename: string;
    media_type: string;
    chunks: ManifestChunk[];
    [key: string]: unknown;
  };
};

export type EvidenceVerification = {
  ok: boolean;
  rule: string;
  reason: string;
  recorded_sha256: string;
  calculated_sha256: string;
  manifest_ok: boolean;
  chunks_checked: number;
  checks: VerificationCheck[];
  engine_version: string;
  duration_ms: number;
  id: string | null;
  verified_at: string | null;
  verified_by_username: string | null;
  severity: Severity;
  confidence: Confidence;
  recommended_action: string;
};

// One saved verify run, as kept in the item's history.
export type VerificationHistoryItem = {
  id: string;
  evidence_id: string;
  verified_at: string;
  verified_by_username: string;
  ok: boolean;
  rule: string;
  reason: string;
  severity: Severity;
  confidence: Confidence;
  recommended_action: string;
  recorded_sha256: string;
  calculated_sha256: string;
  checks: VerificationCheck[];
  chunks_checked: number;
  duration_ms: number;
  engine_version: string;
};

export type PolicyConfig = {
  version: number;
  max_upload_bytes: number;
  allowed_extensions: string[];
  known_extensions: string[];
  reason: string | null;
  changed_by: string | null;
  changed_at: string | null;
};

export type PolicyVersion = {
  version: number;
  max_upload_bytes: number;
  allowed_extensions: string[];
  reason: string;
  changed_by: string | null;
  changed_at: string;
};

export type UserItem = {
  id: string;
  username: string;
  role: string;
  is_active: boolean;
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

const inFlight = new Map<string, Promise<unknown>>();

/**
 * Share one in-progress request between callers that ask for the same thing.
 *
 * Some reads are themselves audited (the audit log, sealed notes). In development,
 * React Strict Mode mounts each component twice, which would send two identical
 * requests and log two reads for one visit. Once the request settles the entry is
 * dropped, so a later visit is a new read and is logged as one.
 */
export function shareInFlight<T>(key: string, start: () => Promise<T>): Promise<T> {
  let pending = inFlight.get(key) as Promise<T> | undefined;
  if (!pending) {
    pending = start().finally(() => inFlight.delete(key));
    inFlight.set(key, pending);
  }
  return pending;
}

async function request<T>(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    rawBody?: BodyInit;
    contentType?: string;
    csrfToken?: string;
  } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.contentType) {
    headers["Content-Type"] = options.contentType;
  } else if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (options.csrfToken) headers["X-CSRF-Token"] = options.csrfToken;

  let requestBody: BodyInit | undefined = undefined;
  if (options.rawBody !== undefined) {
    requestBody = options.rawBody;
  } else if (options.body !== undefined) {
    requestBody = JSON.stringify(options.body);
  }

  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method: options.method ?? "GET",
      headers,
      body: requestBody,
      cache: "no-store",
    });
  } catch {
    throw new ApiRequestError("NETWORK_ERROR", UNREACHABLE, 0);
  }

  if (response.status === 204) return undefined as T;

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

// Auth
export function login(username: string, password: string): Promise<SessionInfo> {
  return request("/auth/login", { method: "POST", body: { username, password } });
}

export function getSession(): Promise<SessionInfo> {
  return request("/auth/me");
}

export function logout(csrfToken: string): Promise<void> {
  return request("/auth/logout", { method: "POST", csrfToken });
}

// Cases
export function listCases(): Promise<CaseItem[]> {
  return request("/cases");
}

export function getCase(caseId: string): Promise<CaseDetail> {
  return request(`/cases/${caseId}`);
}

export function createCase(
  caseNumber: string,
  title: string,
  csrfToken: string,
): Promise<CaseItem> {
  return request("/cases", {
    method: "POST",
    body: { case_number: caseNumber, title },
    csrfToken,
  });
}

export function addCaseMember(
  caseId: string,
  userId: string,
  role: "analyst" | "viewer",
  csrfToken: string,
): Promise<CaseMember> {
  return request(`/cases/${caseId}/members`, {
    method: "POST",
    body: { user_id: userId, role },
    csrfToken,
  });
}

// Evidence
export function listEvidence(caseId: string): Promise<EvidenceItem[]> {
  return request(`/cases/${caseId}/evidence`);
}

export function startEvidenceUpload(
  caseId: string,
  params: {
    original_filename: string;
    media_type: string;
    declared_size_bytes: number;
    chunk_size_bytes: number;
    total_chunks: number;
  },
  csrfToken: string,
): Promise<EvidenceItem> {
  return request(`/cases/${caseId}/evidence`, {
    method: "POST",
    body: params,
    csrfToken,
  });
}

export function uploadEvidenceChunk(
  caseId: string,
  evidenceId: string,
  chunkIndex: number,
  chunkBytes: ArrayBuffer,
  csrfToken: string,
): Promise<{ chunk_index: number; size_bytes: number; sha256: string; replayed: boolean }> {
  return request(`/cases/${caseId}/evidence/${evidenceId}/chunks/${chunkIndex}`, {
    method: "PUT",
    rawBody: chunkBytes,
    contentType: "application/octet-stream",
    csrfToken,
  });
}

export function finalizeEvidenceUpload(
  caseId: string,
  evidenceId: string,
  csrfToken: string,
): Promise<{
  evidence_id: string;
  status: string;
  file_sha256: string;
  manifest_sha256: string;
}> {
  return request(`/cases/${caseId}/evidence/${evidenceId}/finalize`, {
    method: "POST",
    csrfToken,
  });
}

export function verifyEvidenceIntegrity(
  caseId: string,
  evidenceId: string,
  csrfToken: string,
): Promise<EvidenceVerification> {
  return request(`/cases/${caseId}/evidence/${evidenceId}/verify`, {
    method: "POST",
    csrfToken,
  });
}

export function getEvidenceManifest(
  caseId: string,
  evidenceId: string,
): Promise<EvidenceManifest> {
  return request(`/cases/${caseId}/evidence/${evidenceId}/manifest`);
}

export function listVerifications(
  caseId: string,
  evidenceId: string,
): Promise<VerificationHistoryItem[]> {
  return request(`/cases/${caseId}/evidence/${evidenceId}/verifications`);
}

// Custody
export function listCustodyEvents(caseId: string, evidenceId: string): Promise<CustodyLog> {
  return request(`/cases/${caseId}/evidence/${evidenceId}/custody`);
}

export function transferCustody(
  caseId: string,
  evidenceId: string,
  toUserId: string,
  reason: string,
  csrfToken: string,
): Promise<CustodyEvent> {
  return request(`/cases/${caseId}/evidence/${evidenceId}/custody`, {
    method: "POST",
    body: { to_user_id: toUserId, reason },
    csrfToken,
  });
}

// Sealed Notes
export function listSealedNotes(caseId: string, evidenceId: string): Promise<SealedNotesLog> {
  return request(`/cases/${caseId}/evidence/${evidenceId}/notes`);
}

export function sealNote(
  caseId: string,
  evidenceId: string,
  content: string,
  csrfToken: string,
): Promise<SealedNote> {
  return request(`/cases/${caseId}/evidence/${evidenceId}/notes`, {
    method: "POST",
    body: { content },
    csrfToken,
  });
}

// Users
export function listUsers(): Promise<UserItem[]> {
  return request("/admin/users");
}

export function createUser(
  params: { username: string; password: string; role: string },
  csrfToken: string,
): Promise<UserItem> {
  return request("/admin/users", {
    method: "POST",
    body: params,
    csrfToken,
  });
}

// Audit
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

export const AUDIT_EXPORT_URL = "/api/v1/audit/export";

export function reportUrl(caseId: string, format: "json" | "html" | "pdf"): string {
  return `/api/v1/cases/${caseId}/report?format=${format}`;
}

// Admin policy configuration
export function getPolicyConfig(): Promise<PolicyConfig> {
  return request("/admin/config");
}

export function getPolicyHistory(): Promise<PolicyVersion[]> {
  return request("/admin/config/history");
}

export function updatePolicyConfig(
  params: {
    max_upload_bytes: number;
    allowed_extensions: string[];
    reason: string;
    expected_version: number;
  },
  csrfToken: string,
): Promise<PolicyConfig> {
  return request("/admin/config", { method: "PUT", body: params, csrfToken });
}

export function navigateAcrossAuthBoundary(path: "/" | "/login"): void {
  window.location.replace(path);
}
