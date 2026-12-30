// HTTP client for the Engagement API. Reads are retried with bounded backoff;
// writes are never repeated automatically (spec section 10).

import type {
  AdvisoryReference, Engagement, Evidence, Finding, FixtureInfo, GraphEdge, GraphReadModel, GraphViewState, HistoryEntry,
  ImporterInfo, ImportJob, NodeDetail, Note, Observation, Remediation, ReportOptions, ReportRecord, ReportTemplate, Session,
} from "../shared/contracts.ts";

export type ErrorKind = "network" | "forbidden" | "not_found" | "conflict" | "invalid" | "unavailable" | "too_large" | "internal";

export class ApiFailure extends Error {
  status: number;
  code: string;
  kind: ErrorKind;
  details: Record<string, unknown> | undefined;
  constructor(status: number, code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
    this.kind = status === 0 ? "network"
      : status === 403 ? "forbidden"
      : status === 404 ? "not_found"
      : status === 409 ? "conflict"
      : status === 410 ? "unavailable"
      : status === 413 ? "too_large"
      : status === 422 || status === 400 ? "invalid"
      : "internal";
  }
  /** Field-level messages from validation errors, when the service supplies them. */
  get fields(): Record<string, string> {
    const f = this.details?.fields;
    if (f && typeof f === "object") return f as Record<string, string>;
    const one = this.details?.field;
    return typeof one === "string" ? { [one]: this.message } : {};
  }
}

/** Short, user-facing recovery hint per failure class. */
export function recoveryHint(err: unknown): string {
  if (!(err instanceof ApiFailure)) return "Unexpected error. Try again.";
  switch (err.kind) {
    case "network": return "The service could not be reached. Your last committed data is unchanged; check the connection and retry.";
    case "forbidden": return err.message;
    case "not_found": return "This item does not exist or you do not have access to it.";
    case "conflict": return err.message;
    case "unavailable": return err.message;
    case "too_large": return err.message;
    case "invalid": return err.message;
    default: return "The service reported an internal error. Nothing was committed; retry in a moment.";
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const attempts = method === "GET" ? 3 : 1;
  let last: ApiFailure | null = null;
  for (let attempt = 0; attempt < attempts; attempt++) {
    if (attempt > 0) await sleep(300 * 2 ** (attempt - 1));
    let res: Response;
    try {
      res = await fetch(path, {
        method,
        headers: body === undefined ? undefined : { "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: "same-origin",
      });
    } catch {
      last = new ApiFailure(0, "network", "Network error");
      continue;
    }
    if (res.ok) return (await res.json()) as T;
    let payload: { error?: { code?: string; message?: string; details?: Record<string, unknown> } } = {};
    try { payload = await res.json(); } catch { /* non-JSON error body */ }
    last = new ApiFailure(res.status, payload.error?.code ?? "error", payload.error?.message ?? `Request failed (${res.status})`, payload.error?.details);
    if (res.status < 500) break; // only transient server failures are worth retrying
  }
  throw last ?? new ApiFailure(0, "network", "Network error");
}

const get = <T>(path: string) => request<T>("GET", path);
const post = <T>(path: string, body: unknown = {}) => request<T>("POST", path, body);
const patch = <T>(path: string, body: unknown) => request<T>("PATCH", path, body);
const del = <T>(path: string) => request<T>("DELETE", path);
const e = (id: string) => `/api/engagements/${encodeURIComponent(id)}`;

export interface AssetResult { input: string; status: "created" | "duplicate" | "rejected"; identifier?: string; nodeId?: string; reason?: string }
export interface Capabilities {
  /** Set when the saved workspace could not be read and this one started empty. */
  storageNotice?: string;
  discovery: Array<{
    id: string;
    name: string;
    description?: string;
    configurable?: {
      topPorts?: { min: number; max: number; default: number; label?: string };
      udp?: { default: boolean; label?: string };
      ipv6?: { default: boolean; label?: string };
    };
    requires?: string[];
  }>;
  discoveryUnavailableReason: string;
  singleUser?: boolean;
  authMode?: "off" | "local" | "network";
  /** The one operation that acts on a target: a module the operator names. */
  execution: Array<{
    id: string;
    name: string;
    description?: string;
    requires?: string[];
  }>;
  executionUnavailableReason: string;
  /** The inspector's Chat tab, backed by the configured chat model. */
  chat?: {
    id: string;
    available: boolean;
    model: string;
    requires?: string[];
    agentic?: boolean;
    tools?: string[];
  };
  chatUnavailableReason?: string;
  maxArtifactBytes: number;
  mock: boolean;
  /** The service can import a completed scan run by id. */
  scanRuns?: boolean;
}
/** One discovery run started from the workspace. */
export interface DiscoveryJob {
  id: string;
  engagementId: string;
  nodeId: string;
  identifier: string;
  operationId: string;
  settings: { topPorts: number; udp: boolean; ipv6: boolean };
  /** `interrupted`: the server stopped before the job finished. */
  status: "running" | "complete" | "failed" | "interrupted" | "canceled";
  stage: string;
  runId: string | null;
  importId: string | null;
  error: { code: string; message: string } | null;
}
/** One module run started from the workspace, with the operator's authorization. */
export interface ModuleRunJob {
  id: string;
  engagementId: string;
  nodeId: string;
  modulePath: string;
  identifier: string;
  port: number;
  transport: "tcp" | "udp";
  /** `interrupted`: the server stopped before the job finished. */
  status: "running" | "complete" | "failed" | "interrupted";
  stage: string;
  /** `session-opened` is the only proof of concept; `no-session` is an attempt. */
  outcome: "session-opened" | "no-session" | null;
  detail: string;
  /** The MSF commands executed, in order. */
  commands: string[];
  /** Metasploit's console output for those commands. */
  log: string;
  findingId: string | null;
  evidenceId: string | null;
  startedByName: string;
  error: { code: string; message: string } | null;
}
/** One scan started from the New-scan flow: several targets into one engagement. */
export interface ScanJob {
  id: string; engagementId: string; targets: string[];
  /** Canvas nodes for the single-host targets, shown as "scanning" while this job runs. */
  nodeIds?: string[];
  identifier: string;
  settings: { topPorts: number; udp: boolean; ipv6: boolean };
  status: "running" | "complete" | "failed" | "canceled" | "interrupted";
  stage: string; runId: string | null; importId: string | null; startedByName: string;
  error: { code: string; message: string } | null;
}
/** The diff between two finished runs, as orchestration/compare.py computes it. */
export interface RunDiff {
  earlier: { id: string; targets: string[]; start: string | null; status: string };
  later: { id: string; targets: string[]; start: string | null; status: string };
  ports_opened: Array<Record<string, unknown>>;
  ports_closed: Array<Record<string, unknown>>;
  versions_changed: Array<Record<string, unknown>>;
  advisories_appeared: Array<Record<string, unknown>>;
  advisories_disappeared: Array<Record<string, unknown>>;
  modules_confirmed: Array<Record<string, unknown>>;
  modules_unconfirmed: Array<Record<string, unknown>>;
}
/** One run directory written by the scanner. */
export interface ScanRunInfo {
  id: string;
  targets: string[];
  start: string | null;
  finish: string | null;
  status: "running" | "completed" | "failed" | string | null;
  summary: string;
  advisoryCount: number;
}
export interface EvidenceContent { variant: "original" | "redacted"; mediaType: string; encoding: "utf8" | "base64"; filename: string; hash: string; content: string }
export interface VerifyResult { match: boolean; recordedHash: string; computedHash: string; algorithm: string; at: string }
export interface AdvisoryResponse { source: string; note: string; references: AdvisoryReference[] }
/** One Metasploit module that mentions an observed product. */
export interface ModuleCandidate {
  path: string;
  name: string;
  type: "exploit" | "auxiliary";
  /** The discovered version text appears in the module's name or description. */
  versionConfirmed: boolean;
  relevance: number;
  alreadyRecordedFindingId: string | null;
}
export interface ModuleResponse {
  product: string;
  version: string;
  source: string;
  note: string;
  candidates: ModuleCandidate[];
  recordedFindingId: string | null;
}
export interface GraphViewInput { positions: Record<string, { x: number; y: number }>; visibleNodeIds: string[] }

/** One answered question about the open node. */
/** A network action the chat proposes, held until the operator approves or rejects it. */
export interface ChatPending {
  id: string; tool: string; arguments: Record<string, unknown>; summary: string;
}
export interface ChatReply {
  /** `answer` when the model replied; `pending` when it is waiting on approval. */
  status?: "answer" | "pending";
  answer: string;
  /** The model that answered. */
  model: string;
  /** The record sections the server put in the prompt. */
  context: string[];
  /** Closed-vocabulary tools the server ran for this answer, when any. */
  trace?: Array<{ tool: string; arguments: Record<string, unknown>; summary: string }>;
  /** Present only when status is "pending": the action awaiting approval, and its session. */
  pending?: ChatPending;
  sessionId?: string;
}

export interface SettingsField {
  key: string; label: string; secret: boolean; feature: string; placeholder: string;
  source: "environment" | "saved" | "unset"; configured: boolean; editable: boolean; value?: string;
}
export interface SettingsDoc { fields: SettingsField[] }
export interface HealthCheck {
  id: string; label: string; status: "ok" | "warn" | "error"; detail: string;
  required: boolean; feature: string;
}
export interface HealthReport { checks: HealthCheck[]; ok: boolean; blocking: string[] }

export const api = {
  session: () => get<Session>("/api/session"),
  logout: () => post<{ ok: boolean }>("/api/logout", {}),
  health: () => get<HealthReport>("/api/health"),
  settings: () => get<SettingsDoc>("/api/settings"),
  saveSettings: (patch: Record<string, string>) => request<SettingsDoc>("PUT", "/api/settings", patch),
  testLlm: () => post<{ ok: boolean; detail: string }>("/api/settings/test-llm", {}),
  switchUser: (userId: string) => post<Session>("/api/session", { userId }),
  capabilities: () => get<Capabilities>("/api/capabilities"),
  importers: () => get<ImporterInfo[]>("/api/importers"),
  fixtures: () => get<FixtureInfo[]>("/api/fixtures"),
  templates: () => get<ReportTemplate[]>("/api/report-templates"),
  scanRuns: () => get<ScanRunInfo[]>("/api/scan-runs"),

  engagements: () => get<Engagement[]>("/api/engagements"),
  createEngagement: (body: { name: string; purpose: string; ownerId: string; scope: string[]; windowStart: string; windowEnd: string }) => post<Engagement>("/api/engagements", body),
  engagement: (id: string) => get<Engagement>(e(id)),
  graph: (id: string) => get<GraphReadModel>(`${e(id)}/graph`),
  addAssets: (id: string, identifiers: string[]) => post<{ results: AssetResult[]; revision: number }>(`${e(id)}/assets`, { identifiers }),
  removeTarget: (id: string, nodeId: string) => del<{ removedNodeId: string; removedEntityIds: string[]; revision: number }>(`${e(id)}/nodes/${nodeId}`),
  node: (id: string, nodeId: string) => get<NodeDetail>(`${e(id)}/nodes/${nodeId}`),
  history: (id: string) => get<HistoryEntry[]>(`${e(id)}/history?limit=200`),
  addNote: (id: string, nodeId: string, text: string) => post<Note>(`${e(id)}/nodes/${nodeId}/notes`, { text }),
  editNote: (id: string, noteId: string, text: string, expectedRevision: number) => patch<Note>(`${e(id)}/notes/${noteId}`, { text, expectedRevision }),
  advisories: (id: string, nodeId: string) => get<AdvisoryResponse>(`${e(id)}/nodes/${nodeId}/advisories`),
  modules: (id: string, nodeId: string) => get<ModuleResponse>(`${e(id)}/nodes/${nodeId}/modules`),
  /** Ask the configured model about the open node, in the context of the prior turns. */
  chat: (id: string, nodeId: string, body: { question: string; turns: Array<{ question: string; answer: string }> }) =>
    post<ChatReply>(`${e(id)}/nodes/${nodeId}/chat`, body),
  chatResume: (id: string, nodeId: string, body: { sessionId: string; decision: "approve" | "reject" }) =>
    post<ChatReply>(`${e(id)}/nodes/${nodeId}/chat/resume`, body),
  addEdge: (id: string, body: { sourceNodeId: string; targetNodeId: string; relationship: string }) => post<{ edge: GraphEdge; created: boolean }>(`${e(id)}/edges`, body),

  recordFinding: (id: string, body: Record<string, unknown>) => post<{ finding: Finding; nodeId: string; created: boolean }>(`${e(id)}/findings`, body),
  updateFinding: (id: string, findingId: string, body: Record<string, unknown>) => patch<Finding>(`${e(id)}/findings/${findingId}`, body),
  reviewFinding: (id: string, findingId: string, body: Record<string, unknown>) => post<Finding>(`${e(id)}/findings/${findingId}/review`, body),
  assignRemediation: (id: string, findingId: string, body: Record<string, unknown>) => post<{ remediation: Remediation; nodeId: string }>(`${e(id)}/findings/${findingId}/remediations`, body),
  updateRemediation: (id: string, remediationId: string, body: Record<string, unknown>) => patch<Remediation>(`${e(id)}/remediations/${remediationId}`, body),
  updateObservation: (id: string, observationId: string, body: Record<string, unknown>) => patch<Observation>(`${e(id)}/observations/${observationId}`, body),

  listEvidence: (id: string) => get<Array<{ evidence: Evidence; nodeId: string | null }>>(`${e(id)}/evidence`),
  addEvidence: (id: string, body: Record<string, unknown>) => post<{ evidence: Evidence; nodeId: string }>(`${e(id)}/evidence`, body),
  updateEvidence: (id: string, evidenceId: string, body: Record<string, unknown>) => patch<Evidence>(`${e(id)}/evidence/${evidenceId}`, body),
  linkEvidence: (id: string, evidenceId: string, body: { nodeId: string; relationship: string }) => post<{ evidence: Evidence; nodeId: string }>(`${e(id)}/evidence/${evidenceId}/links`, body),
  verifyEvidence: (id: string, evidenceId: string) => post<VerifyResult>(`${e(id)}/evidence/${evidenceId}/verify`),
  evidenceContent: (id: string, evidenceId: string, variant?: "original" | "redacted") =>
    get<EvidenceContent>(`${e(id)}/evidence/${evidenceId}/content${variant ? `?variant=${variant}` : ""}`),

  imports: (id: string) => get<ImportJob[]>(`${e(id)}/imports`),
  createImport: (id: string, body: { fixtureId?: string; importerId?: string | null; filename?: string; content?: string; runId?: string }) => post<ImportJob>(`${e(id)}/imports`, body),

  discoveries: (id: string) => get<DiscoveryJob[]>(`${e(id)}/discoveries`),
  discovery: (id: string, jobId: string) => get<DiscoveryJob>(`${e(id)}/discoveries/${jobId}`),
  startDiscovery: (id: string, body: { operationId: string; nodeId: string; topPorts: number; udp: boolean; ipv6: boolean }) =>
    post<DiscoveryJob>(`${e(id)}/discoveries`, body),
  cancelDiscovery: (id: string, jobId: string) => post<DiscoveryJob>(`${e(id)}/discoveries/${jobId}/cancel`),
  createAndScan: (body: { name?: string; targetsText: string; topPorts: number; udp: boolean; ipv6: boolean }) =>
    post<{ engagementId: string; engagement: Engagement; scan: ScanJob }>("/api/scans", body),
  scans: (id: string) => get<ScanJob[]>(`${e(id)}/scans`),
  compareRuns: (left: string, right: string) =>
    get<RunDiff>(`/api/scan-runs/compare?left=${encodeURIComponent(left)}&right=${encodeURIComponent(right)}`),
  startScan: (id: string, body: { targetsText: string; topPorts: number; udp: boolean; ipv6: boolean }) =>
    post<ScanJob>(`${e(id)}/scans`, body),
  cancelScan: (id: string, jobId: string) => post<ScanJob>(`${e(id)}/scans/${jobId}/cancel`),

  moduleRuns: (id: string) => get<ModuleRunJob[]>(`${e(id)}/module-runs`),
  moduleRun: (id: string, jobId: string) => get<ModuleRunJob>(`${e(id)}/module-runs/${jobId}`),
  /** The operator's authorization: naming one module to run against this node. */
  startModuleRun: (id: string, body: { nodeId: string; modulePath: string }) =>
    post<ModuleRunJob>(`${e(id)}/module-runs`, body),
  commitImport: (id: string, importId: string, resolutions: Record<string, "keep" | "incoming">) => post<ImportJob>(`${e(id)}/imports/${importId}/commit`, { resolutions }),
  cancelImport: (id: string, importId: string) => post<ImportJob>(`${e(id)}/imports/${importId}/cancel`),

  view: (id: string) => get<GraphViewState>(`${e(id)}/view`),
  saveView: (id: string, view: Omit<GraphViewState, "engagementId" | "userId">) => request<{ view: GraphViewState; overwroteNewer: boolean }>("PUT", `${e(id)}/view`, view),

  reports: (id: string) => get<ReportRecord[]>(`${e(id)}/reports`),
  report: (id: string, reportId: string) => get<ReportRecord>(`${e(id)}/reports/${reportId}`),
  createReport: (id: string, body: { options: ReportOptions; graphView: GraphViewInput | null; idempotencyKey: string }) => post<ReportRecord>(`${e(id)}/reports`, body),
  patchReport: (id: string, reportId: string, body: { reviewedNarrative: string; expectedRevision: number }) => patch<ReportRecord>(`${e(id)}/reports/${reportId}`, body),
  requestReview: (id: string, reportId: string, expectedRevision: number) => post<ReportRecord>(`${e(id)}/reports/${reportId}/request-review`, { expectedRevision }),
  publishReport: (id: string, reportId: string, expectedRevision: number) => post<ReportRecord>(`${e(id)}/reports/${reportId}/publish`, { expectedRevision }),
  newReportVersion: (id: string, reportId: string, graphView: GraphViewInput | null) => post<ReportRecord>(`${e(id)}/reports/${reportId}/new-version`, { graphView }),
  cancelReport: (id: string, reportId: string) => post<ReportRecord>(`${e(id)}/reports/${reportId}/cancel`),

  reportExportUrl: (id: string, reportId: string, format: "json" | "csv") => `${e(id)}/reports/${reportId}/export?format=${format}`,
  engagementExportUrl: (id: string, format: "json" | "findings-csv") => `${e(id)}/export?format=${format}`,
  eventsUrl: (id: string) => `/api/events?engagement=${encodeURIComponent(id)}`,
};

/** Download through fetch so access errors surface as messages instead of a broken tab. */
export async function download(url: string): Promise<void> {
  let res: Response;
  try { res = await fetch(url, { credentials: "same-origin" }); } catch { throw new ApiFailure(0, "network", "Network error"); }
  if (!res.ok) {
    let payload: { error?: { code?: string; message?: string } } = {};
    try { payload = await res.json(); } catch { /* ignore */ }
    throw new ApiFailure(res.status, payload.error?.code ?? "error", payload.error?.message ?? "Download failed");
  }
  const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? "export";
  saveBlob(await res.blob(), name);
}

export function saveBlob(blob: Blob, filename: string): void {
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}
