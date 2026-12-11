// Typed client for the PhishGuard API. Types come from the FastAPI OpenAPI
// schema: regenerate with `npm run gen:api` after changing backend/app/schemas.py.
import type { components } from "./schema";

export type ModelInfo = components["schemas"]["ModelInfo"];
export type PredictResponse = components["schemas"]["PredictResponse"];
export type ErrorResponse = components["schemas"]["ErrorResponse"];
export type Health = components["schemas"]["Health"];
export type Evaluation = components["schemas"]["Evaluation"];
export type EvaluationSummary = components["schemas"]["EvaluationSummary"];
export type Metrics = components["schemas"]["Metrics"];
export type Metric = components["schemas"]["Metric"];
export type EvaluatedModel = components["schemas"]["EvaluatedModel"];
export type LabSuiteList = components["schemas"]["LabSuiteList"];
export type LabSuite = components["schemas"]["LabSuite"];
export type LabRun = components["schemas"]["LabRun"];
export type LabRunSummary = components["schemas"]["LabRunSummary"];
export type LabModelResult = components["schemas"]["LabModelResult"];
export type LabSummary = components["schemas"]["LabSummary"];
export type InboxScanResponse = components["schemas"]["InboxScanResponse"];
export type InboxEmailResult = components["schemas"]["InboxEmailResult"];
export type MailboxStatus = components["schemas"]["MailboxStatus"];
export type MailboxConfigRequest = components["schemas"]["MailboxConfigRequest"];
export type MailboxConfigured = components["schemas"]["MailboxConfigured"];
export type MailboxJob = components["schemas"]["MailboxJob"];
export type MailboxMonitor = components["schemas"]["MailboxMonitor"];
export type MailboxAlert = components["schemas"]["MailboxAlert"];
export type MailboxEmail = components["schemas"]["MailboxEmail"];
export type LinkLabels = components["schemas"]["LinkLabels"];
export type LinkLabel = components["schemas"]["LinkLabelItem"]["label"];
export type InboxModelJob = components["schemas"]["InboxModelJob"];

export const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? "http://localhost:8000";

export type ApiFailure =
  | { kind: "backend_unavailable" }
  | { kind: "invalid"; error: ErrorResponse }
  | { kind: "model_unavailable"; error: ErrorResponse }
  | { kind: "error"; error?: ErrorResponse; status: number };

export type ApiResult<T> = { ok: true; data: T } | ({ ok: false } & ApiFailure);

async function request<T>(path: string, init?: RequestInit): Promise<ApiResult<T>> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}/api/v1${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", ...init?.headers },
      cache: "no-store",
    });
  } catch {
    return { ok: false, kind: "backend_unavailable" };
  }
  if (res.ok) return { ok: true, data: (await res.json()) as T };
  let error: ErrorResponse | undefined;
  try {
    error = (await res.json()) as ErrorResponse;
  } catch {
    error = undefined;
  }
  if (res.status === 422 && error) return { ok: false, kind: "invalid", error };
  if (res.status === 503 && error) return { ok: false, kind: "model_unavailable", error };
  if ((res.status === 502 || res.status === 504) && !error?.code) return { ok: false, kind: "backend_unavailable" };
  return { ok: false, kind: "error", error, status: res.status };
}

export const api = {
  health: () => request<Health>("/health"),
  models: () => request<{ models: ModelInfo[] }>("/models"),
  evaluations: () => request<{ runs: EvaluationSummary[] }>("/evaluations"),
  evaluation: (runId: string) => request<Evaluation>(`/evaluations/${encodeURIComponent(runId)}`),
  labSuites: () => request<LabSuiteList>("/lab/suites"),
  labSummary: () => request<LabSummary>("/lab/summary"),
  labRuns: () => request<{ runs: LabRunSummary[] }>("/lab/runs"),
  labRun: (runId: string) => request<LabRun>(`/lab/runs/${encodeURIComponent(runId)}`),
  startLabRun: (suite_id: string, configuration_ids: string[]) =>
    request<LabRun>("/lab/runs", { method: "POST", body: JSON.stringify({ suite_id, configuration_ids }) }),
  inboxScan: (configuration_id: string, emails: { filename: string; content_base64: string }[]) =>
    request<InboxScanResponse>("/inbox/scan", { method: "POST", body: JSON.stringify({ configuration_id, emails }) }),
  trustedDomains: () => request<{ domains: string[] }>("/inbox/trusted"),
  setTrustedDomains: (domains: string[]) => request<{ domains: string[] }>("/inbox/trusted", { method: "PUT", body: JSON.stringify({ domains }) }),
  linkLabels: () => request<LinkLabels>("/inbox/labels"),
  setLinkLabels: (items: { url: string; label: LinkLabel }[]) =>
    request<LinkLabels>("/inbox/labels", { method: "PUT", body: JSON.stringify({ items }) }),
  inboxModelJob: () => request<InboxModelJob>("/inbox/model"),
  inboxModelTrain: () => request<InboxModelJob>("/inbox/model", { method: "POST" }),
  mailbox: () => request<MailboxStatus>("/mailbox"),
  mailboxConfigure: (body: MailboxConfigRequest) => request<MailboxConfigured>("/mailbox", { method: "PUT", body: JSON.stringify(body) }),
  outlookSignIn: (username: string) =>
    request<components["schemas"]["OutlookSignIn"]>("/mailbox/outlook/start", { method: "POST", body: JSON.stringify({ username }) }),
  outlookComplete: (state: string, code: string) =>
    request<MailboxConfigured>("/mailbox/outlook/complete", { method: "POST", body: JSON.stringify({ state, code }) }),
  mailboxForget: () => request<MailboxStatus>("/mailbox", { method: "DELETE" }),
  mailboxScan: (configuration_id: string, limit?: number, resume = false) =>
    request<MailboxJob>("/mailbox/scan", { method: "POST", body: JSON.stringify({ configuration_id, limit: limit || null, resume }) }),
  mailboxScanCancel: () => request<MailboxStatus>("/mailbox/scan/cancel", { method: "POST" }),
  mailboxMonitorStart: (configuration_id: string, interval_seconds: number) =>
    request<MailboxMonitor>("/mailbox/monitor", { method: "POST", body: JSON.stringify({ configuration_id, interval_seconds }) }),
  mailboxMonitorStop: () => request<MailboxMonitor>("/mailbox/monitor", { method: "DELETE" }),
  mailboxAlerts: (after_id = 0) => request<{ alerts: MailboxAlert[] }>(`/mailbox/alerts?after_id=${after_id}`),
  mailboxAlert: (id: number) => request<MailboxAlert>(`/mailbox/alerts/${id}`),
  mailboxAlertsClear: () => request<{ alerts: MailboxAlert[] }>("/mailbox/alerts", { method: "DELETE" }),
  predict: (url: string, configuration_id: string) =>
    request<PredictResponse>("/predict", { method: "POST", body: JSON.stringify({ url, configuration_id }) }),
};

const MAIN_SETS = ["full", "full_platform", "blend"];
const trusted = (m: ModelInfo) => m.configuration_id.endsWith("-trusted");
const own = (m: ModelInfo) => m.configuration_id.endsWith("-inbox");

// Group models in the picker: main full-feature models, trusted-data models,
// defended lab models, feature-set ablations, and dev mocks.
const GROUPS: { label: string; test: (m: ModelInfo) => boolean }[] = [
  { label: "Your Inbox models (trained on your labels)", test: (m) => !m.mock && own(m) },
  { label: "Main models (full features)", test: (m) => !m.mock && !own(m) && !trusted(m) && m.defense === "none" && MAIN_SETS.includes(m.feature_set) },
  { label: "Trusted-data models (Common Crawl, PhiUSIIL, Tranco)", test: (m) => !m.mock && trusted(m) },
  { label: "Defended models (Offline Lab)", test: (m) => !m.mock && !own(m) && !trusted(m) && m.defense !== "none" },
  { label: "Feature-set comparisons", test: (m) => !m.mock && !own(m) && !trusted(m) && m.defense === "none" && !MAIN_SETS.includes(m.feature_set) },
  { label: "Development mocks", test: (m) => m.mock },
];

export function groupModels(models: ModelInfo[]): { label: string; models: ModelInfo[] }[] {
  return GROUPS.map((g) => ({ label: g.label, models: models.filter(g.test) })).filter((g) => g.models.length > 0);
}
