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
  if (res.status === 502 || res.status === 504) return { ok: false, kind: "backend_unavailable" };
  return { ok: false, kind: "error", error, status: res.status };
}

export const api = {
  health: () => request<Health>("/health"),
  models: () => request<{ models: ModelInfo[] }>("/models"),
  evaluations: () => request<{ runs: EvaluationSummary[] }>("/evaluations"),
  evaluation: (runId: string) => request<Evaluation>(`/evaluations/${encodeURIComponent(runId)}`),
  predict: (url: string, configuration_id: string) =>
    request<PredictResponse>("/predict", { method: "POST", body: JSON.stringify({ url, configuration_id }) }),
};
