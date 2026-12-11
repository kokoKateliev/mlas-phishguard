"use client";

import { useId, useRef, useState } from "react";
import { api, type ApiResult, type ModelInfo, type PredictResponse } from "@/api/client";
import { VerdictLegend } from "@/components/VerdictLegend";

type Diagnostic = { model: ModelInfo; result?: ApiResult<PredictResponse> };
type Scan = { url: string; rows: Diagnostic[] };

function outcome({ model, result }: Diagnostic) {
  if (!result) return model.unavailable_reason || "Model unavailable";
  if (!result.ok) return ("error" in result && result.error?.message) || "Could not score this link";
  return result.data.predicted_class === "phishing" ? "Suspicious" : "Not flagged";
}

export function Scanner() {
  const id = useId();
  const inFlight = useRef(false);
  const [url, setUrl] = useState("");
  const [scan, setScan] = useState<Scan | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [invalid, setInvalid] = useState(false);

  async function analyze(event: React.FormEvent) {
    event.preventDefault();
    if (inFlight.current) return;
    const submitted = url.trim();
    if (!/^https?:\/\//i.test(submitted) || submitted.length > 4096) {
      setInvalid(true);
      setError(!submitted ? "Enter a web address." : submitted.length > 4096 ? "Use a link with at most 4,096 characters." : "Start the address with http:// or https://.");
      return;
    }
    inFlight.current = true;
    setBusy(true);
    setInvalid(false);
    setError("");
    setScan(null);
    try {
      const inventory = await api.models();
      if (!inventory.ok) {
        setError("Could not load the models. Check that PhishGuard is running and try again.");
        return;
      }

      const rows: Diagnostic[] = [];
      for (let i = 0; i < inventory.data.models.length; i += 4) {
        const batch = inventory.data.models.slice(i, i + 4);
        rows.push(...await Promise.all(batch.map(async (model) => {
          if (!model.available) return { model };
          try {
            return { model, result: await api.predict(submitted, model.configuration_id) };
          } catch {
            return { model, result: { ok: false, kind: "error", status: 0 } as const };
          }
        })));
      }
      if (rows.length) setScan({ url: submitted, rows });
      else setError("No models are available to analyze this link.");
    } catch {
      setError("The scan could not be completed. Try again.");
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  return (
    <div>
      <form onSubmit={analyze} noValidate>
        <label className="mb-2 block text-sm font-medium" htmlFor={id}>Web address</label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <input id={id} type="text" inputMode="url" autoComplete="off" spellCheck={false} placeholder="https://example.com"
            value={url} onChange={(event) => { setUrl(event.target.value); setError(""); setInvalid(false); }}
            className="scan-input" aria-invalid={invalid} aria-describedby={error ? id + "-error" : undefined} />
          <button type="submit" className="ink-button" disabled={busy}>{busy ? "Analyzing…" : "Analyze"}</button>
        </div>
      </form>
      {error && <p id={id + "-error"} role="alert" className="mt-3 text-sm text-red-200">{error}</p>}
      <p role="status" className="mt-3 text-sm text-slate-400">{busy ? "Checking the link across available models…" : scan ? `Diagnostics ready for ${scan.rows.length} model configurations.` : ""}</p>
      {scan && (
        <section className="mt-8" aria-labelledby={id + "-results"}>
          <h3 id={id + "-results"} className="text-3xl">Model diagnostics</h3>
          <p className="mt-1 break-all font-mono text-sm text-slate-400">{scan.url}</p>
          {scan.url !== url.trim() && <p className="mt-2 text-sm text-amber-300">These results are for the previous address.</p>}
          <div className="mt-4"><VerdictLegend /></div>
          <div className="overflow-x-auto">
            <table className="scan-diagnostics w-full text-left text-sm">
              <caption className="sr-only">Phishing diagnostics by model configuration</caption>
              <thead><tr><th scope="col">Model</th><th scope="col">Verdict</th><th scope="col">Score</th><th scope="col">Threshold</th></tr></thead>
              <tbody>
                {scan.rows.map((row) => {
                  const value = row.result?.ok ? row.result.data : undefined;
                  const tone = value ? value.predicted_class === "phishing" ? "text-red-200" : "text-emerald-200" : "text-slate-400";
                  return (
                    <tr key={row.model.configuration_id}>
                      <th scope="row" className="font-medium">{row.model.label}{row.model.mock && <small className="ml-1 text-slate-400">(demo)</small>}</th>
                      <td className={tone}>{value?.mock ? "Demo score" : outcome(row)}</td>
                      <td>{value?.positive_score.toFixed(3) ?? "—"}</td>
                      <td>{value?.threshold.toFixed(3) ?? "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {scan.rows.some(({ model }) => model.mock) && <p className="mt-4 text-sm text-slate-400">Demo scores do not estimate risk.</p>}
        </section>
      )}
    </div>
  );
}
