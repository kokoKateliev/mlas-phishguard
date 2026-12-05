"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { api, groupModels, type ErrorResponse, type ModelInfo, type PredictResponse } from "@/api/client";

const MAX_URL_LENGTH = 4096;

type ModelsState =
  | { status: "loading" }
  | { status: "ready"; models: ModelInfo[] }
  | { status: "backend_unavailable" }
  | { status: "error"; message: string };

type ScanState =
  | { status: "idle" }
  | { status: "invalid"; message: string; requestId?: string }
  | { status: "loading" }
  | { status: "success"; result: PredictResponse; url: string; modelId: string }
  | { status: "backend_unavailable" }
  | { status: "model_unavailable"; message: string; requestId?: string }
  | { status: "error"; message: string; requestId?: string };

function validateLocally(raw: string): string | null {
  const url = raw.trim();
  if (!url) return "Enter a URL.";
  if (url.length > MAX_URL_LENGTH) return `The URL is longer than ${MAX_URL_LENGTH} characters.`;
  if (!/^https?:\/\//i.test(url)) return "Start the URL with http:// or https://.";
  return null;
}

function messageFrom(error?: ErrorResponse): string {
  return error?.field_errors?.[0]?.message ?? error?.message ?? "Something went wrong.";
}

export function Scanner() {
  const [models, setModels] = useState<ModelsState>({ status: "loading" });
  const [url, setUrl] = useState("");
  const [modelId, setModelId] = useState("");
  const [scan, setScan] = useState<ScanState>({ status: "idle" });
  const inFlight = useRef(false);
  const urlId = useId();
  const modelSelectId = useId();
  const errorId = useId();

  const loadModels = useCallback(async () => {
    setModels({ status: "loading" });
    const res = await api.models();
    if (res.ok) {
      setModels({ status: "ready", models: res.data.models });
      setModelId(
        (current) =>
          current ||
          groupModels(res.data.models)
            .flatMap((g) => g.models)
            .find((m) => m.available)?.configuration_id ||
          "",
      );
    } else if (res.kind === "backend_unavailable") {
      setModels({ status: "backend_unavailable" });
    } else {
      setModels({ status: "error", message: messageFrom("error" in res ? res.error : undefined) });
    }
  }, []);

  useEffect(() => {
    // Initial fetch of the model list from the backend (SC-03).
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadModels();
  }, [loadModels]);

  const selected = models.status === "ready" ? models.models.find((m) => m.configuration_id === modelId) : undefined;
  const stale = scan.status === "success" && (scan.url !== url.trim() || scan.modelId !== modelId);
  const loading = scan.status === "loading";

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (inFlight.current) return; // SC-07: no duplicate requests while submitting
    const local = validateLocally(url);
    if (local) {
      setScan({ status: "invalid", message: local });
      return;
    }
    if (!selected || !selected.available) {
      setScan({ status: "model_unavailable", message: "Choose an available model." });
      return;
    }
    inFlight.current = true;
    setScan({ status: "loading" });
    const submitted = url.trim();
    const res = await api.predict(submitted, modelId);
    inFlight.current = false;
    if (res.ok) setScan({ status: "success", result: res.data, url: submitted, modelId });
    else if (res.kind === "backend_unavailable") setScan({ status: "backend_unavailable" });
    else if (res.kind === "invalid") setScan({ status: "invalid", message: messageFrom(res.error), requestId: res.error.request_id });
    else if (res.kind === "model_unavailable") {
      setScan({ status: "model_unavailable", message: messageFrom(res.error), requestId: res.error.request_id });
      void loadModels();
    } else setScan({ status: "error", message: messageFrom(res.error), requestId: res.error?.request_id });
  }

  return (
    <div className="space-y-6">
      <form onSubmit={onSubmit} noValidate className="space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <div className="space-y-1.5">
          <label htmlFor={urlId} className="block text-sm font-medium">
            URL to analyse
          </label>
          <input
            id={urlId}
            type="text"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            placeholder="https://example.com/login?next=account"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (scan.status === "invalid") setScan({ status: "idle" });
            }}
            aria-invalid={scan.status === "invalid"}
            aria-describedby={scan.status === "invalid" ? errorId : undefined}
            className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm placeholder:text-slate-500 focus:border-cyan-400"
          />
          {scan.status === "invalid" && (
            <p id={errorId} role="alert" className="text-sm text-amber-300">
              <span aria-hidden="true">⚠ </span>
              {scan.message}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-end gap-3">
          <div className="min-w-56 flex-1 space-y-1.5">
            <label htmlFor={modelSelectId} className="block text-sm font-medium">
              Model
            </label>
            {models.status === "ready" ? (
              <select
                id={modelSelectId}
                value={modelId}
                onChange={(e) => setModelId(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
              >
                {groupModels(models.models).map((g) => (
                  <optgroup key={g.label} label={g.label}>
                    {g.models.map((m) => (
                      <option key={m.configuration_id} value={m.configuration_id} disabled={!m.available}>
                        {m.label}
                        {m.available ? "" : " (unavailable)"}
                      </option>
                    ))}
                  </optgroup>
                ))}
              </select>
            ) : (
              <p id={modelSelectId} className="rounded-md border border-slate-800 px-3 py-2 text-sm text-slate-400">
                {models.status === "loading" ? "Loading models…" : "Models unavailable"}
              </p>
            )}
          </div>
          <button
            type="submit"
            disabled={loading || models.status !== "ready"}
            aria-busy={loading}
            className="rounded-md bg-cyan-500 px-5 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? "Analysing…" : "Analyse"}
          </button>
        </div>
      </form>

      <div aria-live="polite" className="space-y-4">
        {models.status === "backend_unavailable" && (
          <Notice tone="error" title="Cannot reach the PhishGuard API">
            Start the backend with <code className="font-mono">make api</code> (or{" "}
            <code className="font-mono">uvicorn backend.app.main:app</code>) and{" "}
            <button type="button" onClick={loadModels} className="underline underline-offset-2">
              try again
            </button>
            .
          </Notice>
        )}
        {models.status === "error" && <Notice tone="error" title="Could not load models">{models.message}</Notice>}
        {models.status === "ready" && models.models.length === 0 && (
          <Notice tone="warn" title="No trained models">
            The API is running but has no model artifacts. Train them with <code className="font-mono">make train</code>{" "}
            and restart the API.
          </Notice>
        )}
        {models.status === "ready" && models.models.length > 0 && !models.models.some((m) => m.available) && (
          <Notice tone="warn" title="No model is available">
            {models.models.map((m) => `${m.label}: ${m.unavailable_reason ?? "unavailable"}`).join(" ")}
          </Notice>
        )}

        {scan.status === "idle" && models.status === "ready" && (
          <p className="text-sm text-slate-400">Enter a full http(s) URL. It is analysed as text and never opened.</p>
        )}
        {scan.status === "loading" && <p className="text-sm text-slate-300">Analysing the URL…</p>}
        {scan.status === "backend_unavailable" && (
          <Notice tone="error" title="The API did not respond">
            No result was produced. Check that the backend is running, then submit again.
          </Notice>
        )}
        {scan.status === "model_unavailable" && (
          <Notice tone="error" title="Model unavailable" requestId={scan.requestId}>
            {scan.message} No other model was used in its place.
          </Notice>
        )}
        {scan.status === "error" && (
          <Notice tone="error" title="Request failed" requestId={scan.requestId}>
            {scan.message}
          </Notice>
        )}
        {scan.status === "success" && <ResultCard scan={scan} stale={stale} />}
      </div>
    </div>
  );
}

function Notice({
  tone,
  title,
  requestId,
  children,
}: {
  tone: "error" | "warn";
  title: string;
  requestId?: string;
  children: React.ReactNode;
}) {
  const color = tone === "error" ? "border-rose-500/50 bg-rose-950/40" : "border-amber-500/50 bg-amber-950/30";
  return (
    <div role={tone === "error" ? "alert" : "status"} className={`rounded-lg border p-4 text-sm ${color}`}>
      <p className="font-semibold">
        <span aria-hidden="true">{tone === "error" ? "✕ " : "⚠ "}</span>
        {title}
      </p>
      <div className="mt-1 text-slate-200">{children}</div>
      {requestId && <p className="mt-2 font-mono text-xs text-slate-400">Request ID {requestId}</p>}
    </div>
  );
}

function ResultCard({ scan, stale }: { scan: Extract<ScanState, { status: "success" }>; stale: boolean }) {
  const r = scan.result;
  const phishing = r.predicted_class === "phishing";
  return (
    <section
      aria-labelledby="result-heading"
      className={`space-y-4 rounded-xl border p-5 ${stale ? "border-slate-700 opacity-60" : "border-slate-700 bg-slate-900"}`}
    >
      {stale && (
        <p role="status" className="rounded-md bg-amber-950/50 px-3 py-2 text-sm text-amber-200">
          <span aria-hidden="true">⚠ </span>
          This result is for the previous input. Analyse again to update it.
        </p>
      )}
      {r.mock && (
        <p className="rounded-md border border-fuchsia-500/50 bg-fuchsia-950/40 px-3 py-2 text-sm text-fuchsia-200">
          <strong>Mock result.</strong> This score comes from a placeholder, not a trained model, and is not a
          measurement.
        </p>
      )}
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="result-heading" className={`text-xl font-semibold ${phishing ? "text-rose-300" : "text-emerald-300"}`}>
          <span aria-hidden="true">{phishing ? "⚠ " : "✓ "}</span>
          {phishing ? "Predicted phishing" : "Not flagged by this model"}
        </h2>
        <span className="text-xs text-slate-400">{r.processing_ms.toFixed(1)} ms</span>
      </div>
      <p className="break-all font-mono text-xs text-slate-400">{scan.url}</p>

      <ScoreBar score={r.positive_score} threshold={r.threshold} />

      <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-sm sm:grid-cols-4">
        <Fact term="Configuration" value={r.configuration_id} />
        <Fact term="Model version" value={r.model_version} />
        <Fact term="Feature schema" value={r.feature_schema_version} />
        <Fact term="Threshold" value={r.threshold.toFixed(2)} />
      </dl>

      {r.observations.length > 0 && (
        <div>
          <h3 className="mb-1 text-sm font-semibold">Observations</h3>
          <p className="mb-1 text-xs text-slate-400">Notable properties of the URL. They describe it; they do not explain the score.</p>
          <ul className="list-inside list-disc text-sm text-slate-300">
            {r.observations.map((o) => (
              <li key={o.key}>{o.text}</li>
            ))}
          </ul>
        </div>
      )}

      <details className="text-sm">
        <summary className="cursor-pointer font-semibold">
          Feature values ({Object.keys(r.features).length}, schema {r.feature_schema_version})
        </summary>
        <table className="mt-2 w-full text-left">
          <caption className="sr-only">Feature values passed to the model</caption>
          <tbody>
            {Object.entries(r.features).map(([k, v]) => (
              <tr key={k} className="border-t border-slate-800">
                <th scope="row" className="py-1 pr-4 font-mono font-normal text-slate-400">
                  {k}
                </th>
                <td className="py-1 font-mono">{String(v)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>

      <p className="border-t border-slate-800 pt-3 text-xs text-slate-400">{r.limitation}</p>
      <p className="font-mono text-xs text-slate-500">Request ID {r.request_id}</p>
    </section>
  );
}

function Fact({ term, value }: { term: string; value: string }) {
  return (
    <div>
      <dt className="text-xs text-slate-400">{term}</dt>
      <dd className="font-mono">{value}</dd>
    </div>
  );
}

function ScoreBar({ score, threshold }: { score: number; threshold: number }) {
  return (
    <div>
      <div className="mb-1 flex justify-between text-sm">
        <span>Model score (phishing)</span>
        <span className="font-mono">
          {score.toFixed(3)} {score >= threshold ? "≥" : "<"} threshold {threshold.toFixed(2)}
        </span>
      </div>
      <div
        className="relative h-2.5 rounded-full bg-slate-800"
        role="meter"
        aria-label="Model score"
        aria-valuemin={0}
        aria-valuemax={1}
        aria-valuenow={score}
      >
        <div className="h-full rounded-full bg-cyan-400" style={{ width: `${Math.min(100, score * 100)}%` }} />
        <div
          className="absolute -top-1 h-4.5 w-0.5 bg-slate-100"
          style={{ left: `${threshold * 100}%` }}
          title={`Threshold ${threshold}`}
        />
      </div>
    </div>
  );
}
