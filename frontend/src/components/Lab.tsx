"use client";

import { useCallback, useEffect, useId, useState } from "react";
import {
  api,
  groupModels,
  type LabModelResult,
  type LabRun,
  type LabRunSummary,
  type LabSuiteList,
  type LabSummary,
  type Metric,
  type ModelInfo,
} from "@/api/client";
import { TableScroll } from "@/components/TableScroll";

const pct = (v: number | null | undefined, d = 1) => (v == null ? "N/A" : `${(100 * v).toFixed(d)}%`);
const num = (v: number | null | undefined, d = 3) => (v == null ? "N/A" : v.toFixed(d));

function M({ m, percent = true }: { m?: Metric | null; percent?: boolean }) {
  if (!m) return <span className="text-slate-500">—</span>;
  if (m.value == null)
    return (
      <span title={m.reason ?? undefined} className="text-slate-400">
        N/A<span className="sr-only"> ({m.reason})</span>
      </span>
    );
  return <>{percent ? pct(m.value) : num(m.value)}</>;
}

function Banner({ text }: { text: string }) {
  return (
    <p role="note" className="rounded-md border border-amber-500/50 bg-amber-950/30 px-3 py-2 text-sm text-amber-200">
      <strong>Synthetic offline experiment.</strong> {text.replace(/^Synthetic offline experiment:\s*(.)/i, (_, c: string) => c.toUpperCase())}
    </p>
  );
}

function Box({ tone, title, children }: { tone: "error" | "warn" | "info"; title: string; children?: React.ReactNode }) {
  const cls =
    tone === "error"
      ? "border-red-500/50 bg-red-950/30 text-red-200"
      : tone === "warn"
        ? "border-amber-500/50 bg-amber-950/30 text-amber-200"
        : "border-slate-700 bg-slate-900 text-slate-300";
  return (
    <div role={tone === "error" ? "alert" : "status"} className={`rounded-md border px-3 py-2 text-sm ${cls}`}>
      <p className="font-medium">{title}</p>
      {children && <div className="mt-1">{children}</div>}
    </div>
  );
}

const DEFENSE_LABEL: Record<string, string> = { none: "Baseline", normalization: "Normalization (norm-1)", augmentation: "Augmentation" };
const th = "px-2 py-1.5 text-left font-medium text-slate-400";
const td = "px-2 py-1.5 tabular-nums";

function defenseKind(d: unknown): string {
  return (d as { kind?: string } | null)?.kind ?? "none";
}

// Summary table across all suites and defended models

function SummaryView({ s }: { s: LabSummary }) {
  const ids = s.configuration_ids;
  const name = (id: string) => `${id.startsWith("lr") ? "LR" : "RF"} · ${DEFENSE_LABEL[defenseKind(s.models[id]?.defense)]}`;
  return (
    <section aria-labelledby="lab-summary" className="space-y-4">
      <div>
        <h2 id="lab-summary" className="text-lg font-semibold">
          Baseline vs defended models
        </h2>
        <p className="mt-1 text-sm text-slate-400">
          Saved CLI summary from {s.generated_at_utc}. Clean metrics are on the real test partition ({s.clean_test.rows.toLocaleString()} URLs) at
          each model&apos;s validation-chosen threshold; robustness numbers are on the synthetic suites.
        </p>
      </div>
      <TableScroll label="Clean test performance" className="rounded-lg border border-slate-800">
        <table className="w-full text-sm">
          <caption className="px-2 py-2 text-left text-sm font-medium">Clean test performance (real data)</caption>
          <thead className="border-b border-slate-800">
            <tr>
              <th scope="col" className={th}>Model</th>
              <th scope="col" className={th}>Recall</th>
              <th scope="col" className={th}>FPR</th>
              <th scope="col" className={th}>Precision</th>
              <th scope="col" className={th}>F1</th>
              <th scope="col" className={th}>MCC</th>
            </tr>
          </thead>
          <tbody>
            {ids.map((id) => {
              const m = s.clean_test.metrics[id];
              return (
                <tr key={id} className="border-b border-slate-900 last:border-0">
                  <th scope="row" className="px-2 py-1.5 text-left font-normal">{name(id)}</th>
                  <td className={td}><M m={m?.recall} /></td>
                  <td className={td}><M m={m?.fpr} /></td>
                  <td className={td}><M m={m?.precision} /></td>
                  <td className={td}><M m={m?.f1} percent={false} /></td>
                  <td className={td}><M m={m?.mcc} percent={false} /></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </TableScroll>
      {s.suites.map((suite) => (
        <TableScroll key={suite.suite_id} label={`${suite.suite_id} summary`} className="rounded-lg border border-slate-800">
          <table className="w-full text-sm">
            <caption className="px-2 py-2 text-left text-sm font-medium">
              {suite.suite_id}{" "}
              <span className="font-normal text-slate-400">
                (run {suite.run_id}, {suite.status}
                {suite.comparable ? "" : ", excluded from comparison"})
              </span>
            </caption>
            <thead className="border-b border-slate-800">
              <tr>
                <th scope="col" className={th}>Model</th>
                <th scope="col" className={th}>Detected originals</th>
                <th scope="col" className={th}>Flip rate</th>
                <th scope="col" className={th} title="Eligible = scenario-phishing originals the model detected">Simulated ASR</th>
                <th scope="col" className={th}>Invariance violations</th>
                <th scope="col" className={th}>Control false positives</th>
                <th scope="col" className={th}>Queries</th>
              </tr>
            </thead>
            <tbody>
              {suite.models.map((m) => (
                <tr key={m.configuration_id} className="border-b border-slate-900 last:border-0">
                  <th scope="row" className="px-2 py-1.5 text-left font-normal">{name(m.configuration_id)}</th>
                  <td className={td}><M m={m.detection_rate} /></td>
                  <td className={td}><M m={m.flip_rate} /></td>
                  <td className={td}>
                    <M m={m.asr.value} /> <span className="text-slate-500">({m.asr.evaded}/{m.asr.eligible})</span>
                  </td>
                  <td className={td}>
                    {m.invariance ? `${m.invariance.violations}/${m.invariance.checked}` : <span className="text-slate-500">not declared</span>}
                  </td>
                  <td className={td}>
                    {m.controls.false_positives}/{m.controls.variants}
                  </td>
                  <td className={td}>{m.query_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      ))}
    </section>
  );
}

// Single suite run details

function ModelResult({ m }: { m: LabModelResult }) {
  return (
    <div className="min-w-0 space-y-2 rounded-lg border border-slate-800 p-3">
      <h4 className="font-medium">
        {m.label} <span className="text-sm font-normal text-slate-400">threshold {num(m.threshold, 4)}</span>
      </h4>
      <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm sm:grid-cols-4">
        <dt className="text-slate-400">Flip rate</dt>
        <dd className="tabular-nums"><M m={m.flip_rate} /></dd>
        <dt className="text-slate-400">Simulated ASR</dt>
        <dd className="tabular-nums">
          <M m={m.asr.value} /> ({m.asr.evaded}/{m.asr.eligible})
        </dd>
        <dt className="text-slate-400">Mean score change</dt>
        <dd className="tabular-nums">{num(m.score_delta?.mean)}</dd>
        <dt className="text-slate-400">Invariance violations</dt>
        <dd className="tabular-nums">{m.invariance ? `${m.invariance.violations}/${m.invariance.checked}` : "not declared"}</dd>
        <dt className="text-slate-400">Control false positives</dt>
        <dd className="tabular-nums">
          {m.controls.false_positives}/{m.controls.variants}
        </dd>
        <dt className="text-slate-400">Queries</dt>
        <dd className="tabular-nums">{m.query_count}</dd>
      </dl>
      <TableScroll label={`${m.label} results by transform`}>
        <table className="w-full text-sm">
          <caption className="sr-only">Per-transform results for {m.label}</caption>
          <thead className="border-b border-slate-800">
            <tr>
              <th scope="col" className={th}>Transform</th>
              <th scope="col" className={th}>Variants</th>
              <th scope="col" className={th}>Flip rate</th>
              <th scope="col" className={th}>Mean score change</th>
              <th scope="col" className={th}>Evasions / eligible</th>
            </tr>
          </thead>
          <tbody>
            {m.per_transform.map((t) => (
              <tr key={t.transform} className="border-b border-slate-900 last:border-0">
                <th scope="row" className="px-2 py-1.5 text-left font-mono text-xs font-normal">{t.transform}</th>
                <td className={td}>{t.n}</td>
                <td className={td}><M m={t.flip_rate} /></td>
                <td className={td}>{num(t.mean_delta)}</td>
                <td className={td}>{t.eligible ? `${t.evasions}/${t.eligible}` : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
      {m.evasion_examples.length > 0 && (
        <details className="text-sm">
          <summary className="cursor-pointer text-slate-300">Synthetic evasion examples ({m.evasion_examples.length})</summary>
          <ul className="mt-2 space-y-2">
            {m.evasion_examples.map((e) => (
              <li key={`${e.parent_id}-${e.transform}`} className="rounded border border-slate-800 p-2">
                <p className="text-xs text-slate-400">
                  {e.transform}: {num(e.original_score)} → {num(e.variant_score)}
                </p>
                <p className="break-all font-mono text-xs">{e.original}</p>
                <p className="break-all font-mono text-xs text-slate-300">{e.variant}</p>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

function RunView({ run }: { run: LabRun }) {
  return (
    <section aria-labelledby="lab-run" className="space-y-3">
      <h3 id="lab-run" className="break-words text-base font-semibold">
        Run {run.run_id}
      </h3>
      <Banner text={run.banner} />
      {run.status !== "complete" && (
        <Box tone="warn" title={`Run ${run.status}: excluded from comparisons`}>
          {run.incomplete_reason}
        </Box>
      )}
      <p className="text-sm text-slate-400">
        Suite {run.suite.suite_id} · {run.originals_evaluated} originals, {run.variants_valid} valid variants
        {Object.keys(run.variants_invalid).length > 0 && `, ${Object.values(run.variants_invalid).reduce((a, b) => a + b, 0)} invalid`} ·{" "}
        {run.elapsed_seconds.toFixed(2)}s of {run.deadline_seconds}s
      </p>
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {run.models.map((m) => (
          <ModelResult key={m.configuration_id} m={m} />
        ))}
      </div>
    </section>
  );
}

// Main Offline Lab page

type Load<T> = { status: "loading" } | { status: "backend_unavailable" } | { status: "missing" } | { status: "ready"; data: T };

export function Lab() {
  const suiteId = useId();
  const [suites, setSuites] = useState<Load<LabSuiteList>>({ status: "loading" });
  const [summary, setSummary] = useState<Load<LabSummary>>({ status: "loading" });
  const [models, setModels] = useState<ModelInfo[]>([]);
  const [runs, setRuns] = useState<LabRunSummary[]>([]);
  const [suite, setSuite] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [run, setRun] = useState<LabRun | null>(null);
  const [failure, setFailure] = useState<{ title: string; text?: string } | null>(null);

  const loadRuns = useCallback(async () => {
    const r = await api.labRuns();
    if (r.ok) setRuns(r.data.runs);
  }, []);

  const load = useCallback(async () => {
    const [s, sm, ms] = await Promise.all([api.labSuites(), api.labSummary(), api.models()]);
    if (!s.ok) {
      setSuites({ status: s.kind === "backend_unavailable" ? "backend_unavailable" : "missing" });
      setSummary({ status: "missing" });
      return;
    }
    setSuites({ status: "ready", data: s.data });
    setSuite((cur) => cur || s.data.suites[0]?.suite_id || "");
    setSummary(sm.ok ? { status: "ready", data: sm.data } : { status: "missing" });
    if (ms.ok) {
      const usable = ms.data.models.filter((m) => !m.mock && m.feature_set === "full");
      setModels(usable);
      setPicked((cur) => (cur.length ? cur : usable.filter((m) => m.available && m.defense === "none").map((m) => m.configuration_id)));
    }
    await loadRuns();
  }, [loadRuns]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load]);

  async function start() {
    setBusy(true);
    setFailure(null);
    const r = await api.startLabRun(suite, picked);
    setBusy(false);
    if (r.ok) {
      setRun(r.data);
    } else if (r.kind === "backend_unavailable") {
      setFailure({ title: "Cannot reach the PhishGuard API", text: "Start it with `make api` and try again." });
    } else {
      const err = "error" in r ? r.error : undefined;
      const title =
        err?.code === "lab_busy" ? "Another lab run is in progress" : err?.code === "lab_timeout" ? "The run passed its deadline" : "The run did not complete";
      setFailure({ title, text: err?.message });
    }
    await loadRuns();
  }

  async function open(id: string) {
    if (!id) return;
    const r = await api.labRun(id);
    if (r.ok) setRun(r.data);
    else setFailure({ title: "Could not load that run" });
  }

  if (suites.status === "loading") return <p className="text-sm text-slate-400" role="status">Loading the lab…</p>;
  if (suites.status === "backend_unavailable")
    return (
      <Box tone="error" title="Cannot reach the PhishGuard API">
        Start it with <code>make api</code>, then reload this page.
      </Box>
    );
  if (suites.status === "missing" || suites.data.suites.length === 0)
    return <Box tone="info" title="No fixture suites available">Generate them with <code>make lab-fixtures</code>.</Box>;

  const s = suites.data;
  return (
    <div className="space-y-8">
      <Banner text={s.banner} />
      {summary.status === "ready" ? (
        <SummaryView s={summary.data} />
      ) : (
        <Box tone="info" title="No saved lab summary yet">
          Run <code>make lab</code> to train the defenses and write the comparison.
        </Box>
      )}

      <section aria-labelledby="lab-new" className="space-y-4 rounded-xl border border-slate-800 p-4">
        <h2 id="lab-new" className="text-lg font-semibold">
          Run a suite
        </h2>
        <div className="flex flex-wrap gap-6">
          <div className="min-w-0 max-w-full space-y-1.5">
            <label htmlFor={suiteId} className="block text-sm font-medium">
              Suite
            </label>
            <select
              id={suiteId}
              value={suite}
              onChange={(e) => setSuite(e.target.value)}
              className="max-w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            >
              {s.suites.map((x) => (
                <option key={x.suite_id} value={x.suite_id}>
                  {x.suite_id} ({x.originals} originals, {x.variants} variants)
                </option>
              ))}
            </select>
            <p className="max-w-md text-xs text-slate-400">{s.suites.find((x) => x.suite_id === suite)?.description}</p>
          </div>
          <fieldset className="space-y-1.5">
            <legend className="text-sm font-medium">Models (up to 6)</legend>
            {groupModels(models).map((g) => (
              <div key={g.label} className="space-y-1">
                <p className="text-xs text-slate-400">{g.label}</p>
                {g.models.map((m) => (
                  <label key={m.configuration_id} className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      disabled={!m.available}
                      checked={picked.includes(m.configuration_id)}
                      onChange={(e) =>
                        setPicked((cur) =>
                          e.target.checked ? [...cur, m.configuration_id].slice(0, 6) : cur.filter((x) => x !== m.configuration_id),
                        )
                      }
                    />
                    {m.label}
                    {!m.available && <span className="text-slate-500"> (unavailable)</span>}
                  </label>
                ))}
              </div>
            ))}
          </fieldset>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={start}
            disabled={busy || !suite || picked.length === 0}
            className="rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50"
          >
            {busy ? "Running…" : "Run offline"}
          </button>
          <p className="text-xs text-slate-400">
            Budget {s.suites[0]?.max_originals} originals × {s.suites[0]?.max_variants_per_original} variants, deadline {s.deadline_seconds}s. Nothing is
            fetched.
          </p>
        </div>
        {busy && <p role="status" className="text-sm text-slate-400">Scoring synthetic variants…</p>}
        {failure && (
          <Box tone="error" title={failure.title}>
            {failure.text}
          </Box>
        )}
        {runs.length > 0 && (
          <div className="min-w-0 max-w-full space-y-1.5">
            <label htmlFor={`${suiteId}-runs`} className="block text-sm font-medium">
              Saved runs
            </label>
            <select
              id={`${suiteId}-runs`}
              defaultValue=""
              onChange={(e) => void open(e.target.value)}
              className="max-w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            >
              <option value="">Choose a saved run…</option>
              {runs.map((r) => (
                <option key={r.run_id} value={r.run_id}>
                  {r.run_id} · {r.suite_id} · {r.status} · {r.kind}
                </option>
              ))}
            </select>
          </div>
        )}
      </section>

      {run && <RunView run={run} />}
    </div>
  );
}
