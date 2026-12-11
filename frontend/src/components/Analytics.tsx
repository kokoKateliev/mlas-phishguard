"use client";

import { useCallback, useEffect, useState } from "react";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, type EvaluatedModel, type Evaluation, type EvaluationSummary, type Metric, type Metrics } from "@/api/client";
import { TableScroll } from "@/components/TableScroll";

// Chart colors for Logistic Regression and Random Forest
const FAMILY_COLOR: Record<string, string> = { logistic_regression: "#338ced", random_forest: "#e76624", blend: "#2fa36b" };
const OP_LABEL: Record<string, string> = { max_val_f1: "Max validation F1", val_fpr_target: "1% validation FPR target" };

type LoadState =
  | { status: "loading" }
  | { status: "backend_unavailable" }
  | { status: "empty" }
  | { status: "error"; message: string }
  | { status: "ready"; runs: EvaluationSummary[] };

const pct = (v: number | null | undefined, d = 2) => (v == null ? "N/A" : `${(100 * v).toFixed(d)}%`);
const num = (v: number | null | undefined, d = 3) => (v == null ? "N/A" : v.toFixed(d));

function M({ m, percent }: { m?: Metric | null; percent?: boolean }) {
  if (!m) return <span className="text-slate-500">—</span>;
  if (m.value == null)
    return (
      <span title={m.reason ?? undefined} className="text-slate-400">
        N/A<span className="sr-only"> ({m.reason})</span>
      </span>
    );
  return <>{percent ? pct(m.value) : num(m.value)}</>;
}

export function Analytics() {
  const [state, setState] = useState<LoadState>({ status: "loading" });
  const [runId, setRunId] = useState("");
  const [run, setRun] = useState<Evaluation | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [op, setOp] = useState("max_val_f1");

  const load = useCallback(async () => {
    setState({ status: "loading" });
    const res = await api.evaluations();
    if (!res.ok) {
      setState(res.kind === "backend_unavailable" ? { status: "backend_unavailable" } : { status: "error", message: "Could not list runs." });
      return;
    }
    if (res.data.runs.length === 0) {
      setState({ status: "empty" });
      return;
    }
    setState({ status: "ready", runs: res.data.runs });
    setRunId((cur) => cur || res.data.runs[0].run_id);
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load]);

  useEffect(() => {
    if (!runId) return;
    let cancelled = false;
    void api.evaluation(runId).then((res) => {
      if (cancelled) return;
      if (res.ok) {
        setRun(res.data);
        setRunError(null);
      } else {
        setRun(null);
        setRunError(res.kind === "backend_unavailable" ? "The API did not respond." : "This run could not be loaded.");
      }
    });
    return () => {
      cancelled = true;
    };
  }, [runId]);

  if (state.status === "loading") return <p className="text-sm text-slate-300">Loading saved runs…</p>;
  if (state.status === "backend_unavailable")
    return (
      <Box title="Cannot reach the PhishGuard API" tone="error">
        Start the backend with <code className="font-mono">make api</code> and{" "}
        <button type="button" className="underline" onClick={load}>
          try again
        </button>
        .
      </Box>
    );
  if (state.status === "error") return <Box title="Error" tone="error">{state.message}</Box>;
  if (state.status === "empty")
    return (
      <section className="rounded-xl border border-dashed border-slate-700 p-8 text-center">
        <h2 className="text-lg font-semibold">No measured evaluation runs yet</h2>
        <p className="mx-auto mt-2 max-w-prose text-sm text-slate-400">
          Run <code className="font-mono">make evaluate</code> to score the frozen models. Placeholder numbers are never
          shown in their place.
        </p>
      </section>
    );

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end gap-4">
        <label className="min-w-0 max-w-full space-y-1 text-sm">
          <span className="block font-medium">Evaluation run</span>
          <select value={runId} onChange={(e) => setRunId(e.target.value)} className="max-w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs">
            {state.runs.map((r) => (
              <option key={r.run_id} value={r.run_id}>
                {r.run_id}
              </option>
            ))}
          </select>
        </label>
        <fieldset className="text-sm">
          <legend className="mb-1 font-medium">Operating point</legend>
          <div className="flex gap-1 rounded-md border border-slate-700 p-1">
            {Object.entries(OP_LABEL).map(([k, label]) => (
              <label key={k} className={`cursor-pointer rounded px-3 py-1 ${op === k ? "bg-cyan-500/20 text-cyan-200" : "text-slate-300"}`}>
                <input type="radio" name="op" value={k} checked={op === k} onChange={() => setOp(k)} className="sr-only" />
                {label}
              </label>
            ))}
          </div>
        </fieldset>
      </div>
      {runError && <Box title="Run unavailable" tone="error">{runError}</Box>}
      {run && <RunView run={run} op={op} />}
    </div>
  );
}

function Box({ title, tone, children }: { title: string; tone: "error" | "info"; children: React.ReactNode }) {
  return (
    <div role={tone === "error" ? "alert" : "note"} className={`rounded-lg border p-4 text-sm ${tone === "error" ? "border-rose-500/50 bg-rose-950/40" : "border-slate-700 bg-slate-900"}`}>
      <p className="font-semibold">
        <span aria-hidden="true">{tone === "error" ? "✕ " : "ℹ "}</span>
        {title}
      </p>
      <div className="mt-1 text-slate-200">{children}</div>
    </div>
  );
}

function Section({ id, title, children, note }: { id: string; title: string; children: React.ReactNode; note?: React.ReactNode }) {
  return (
    <section aria-labelledby={id} className="space-y-3">
      <h2 id={id} className="text-lg font-semibold">
        {title}
      </h2>
      {note && <p className="text-sm text-slate-400">{note}</p>}
      {children}
    </section>
  );
}

const th = "px-2 py-1.5 text-left font-medium text-slate-400";
const td = "px-2 py-1.5 font-mono tabular-nums";

function RunView({ run, op }: { run: Evaluation; op: string }) {
  const full = run.models.filter((m) => m.feature_set === "full");
  const d = run.dataset;
  return (
    <div className="space-y-10">
      <dl className="grid grid-cols-2 gap-x-6 gap-y-2 rounded-xl border border-slate-800 bg-slate-900 p-4 text-sm sm:grid-cols-4">
        {[
          ["Run", run.run_id],
          ["Created (UTC)", run.created_at_utc],
          ["Dataset", run.dataset_id],
          ["Split", run.split_id],
          ["Seed", String(run.seed)],
          ["Features", run.feature_schema_version],
          ["Positive class", `${run.positive_class.label} (${run.positive_class.value})`],
          ["Status", run.measured ? "Measured" : "Not measured"],
        ].map(([k, v]) => (
          <div key={k}>
            <dt className="text-xs text-slate-400">{k}</dt>
            <dd className="break-all font-mono text-xs">{v}</dd>
          </div>
        ))}
        <div className="col-span-full text-xs text-slate-400">Protocol: {run.protocol}</div>
      </dl>

      <Section id="dataset" title="Dataset and split">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <TableScroll label="Dataset partitions">
            <table className="w-full text-sm">
              <caption className="mb-1 text-left text-xs text-slate-400">Partitions (grouped by registrable domain)</caption>
              <thead>
                <tr className="border-b border-slate-800">
                  {["Partition", "URLs", "Benign", "Phishing", "Hosts", "Groups"].map((h) => (
                    <th key={h} scope="col" className={th}>
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {Object.entries(d.partitions).map(([p, c]) => (
                  <tr key={p} className="border-b border-slate-800/60">
                    <th scope="row" className={`${th} text-slate-200`}>
                      {p}
                    </th>
                    <td className={td}>{c.urls.toLocaleString()}</td>
                    <td className={td}>{c.benign.toLocaleString()}</td>
                    <td className={td}>
                      {c.phishing.toLocaleString()} <span className="text-slate-500">({pct(c.phishing / c.urls, 1)})</span>
                    </td>
                    <td className={td}>{c.unique_hosts.toLocaleString()}</td>
                    <td className={td}>{c.unique_groups.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
          <ul className="space-y-1 text-sm text-slate-300">
            {Object.entries(d.sources).map(([k, s]) => (
              <li key={k}>
                <span className="font-medium text-slate-100">{s.name}</span>: snapshot {s.retrieved_at_utc}, sha256{" "}
                <code className="font-mono text-xs">{s.sha256.slice(0, 12)}</code>
              </li>
            ))}
            <li>
              Retained {d.counts.retained?.toLocaleString()} of {d.counts.raw?.toLocaleString()} rows; Kaggle rows labelled
              malicious are excluded; only verified PhishTank rows are kept.
            </li>
            <li>Prefix normalization: scheme and a leading www. are ignored (Kaggle benign URLs almost all carry an added prefix).</li>
            <li>
              Dataset fingerprint <code className="font-mono text-xs">{d.fingerprint.slice(0, 16)}</code>
            </li>
          </ul>
        </div>
      </Section>

      <Section id="metrics" title={`Model comparison on the test partition: ${OP_LABEL[op]}`} note="Thresholds were fixed on validation before the test partition was scored. N/A means the metric is undefined (hover for the reason), not zero.">
        <TableScroll label="Model comparison">
          <table className="w-full min-w-[720px] text-sm">
            <thead>
              <tr className="border-b border-slate-800">
                {["Model", "Threshold", "Precision", "Recall", "F1", "MCC", "FPR", "ROC-AUC", "AP"].map((h) => (
                  <th key={h} scope="col" className={th}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              <MetricRow label={`Majority class (always ${run.baseline.majority_class ? "phishing" : "benign"})`} threshold={null} m={run.baseline.metrics.test} />
              {full.map((m) => {
                const o = m.operating_points[op];
                return o?.test ? <MetricRow key={m.configuration_id} label={m.label} threshold={o.threshold} m={o.test} color={FAMILY_COLOR[m.family]} /> : null;
              })}
            </tbody>
          </table>
        </TableScroll>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          {full.map((m) => {
            const t = m.operating_points[op]?.test;
            return t ? <ConfusionMatrix key={m.configuration_id} title={m.label} m={t} /> : null;
          })}
        </div>
        <p className="text-xs text-slate-400">
          Grouped CV on train (mean F1 at 0.5 ± spread across 3 folds, descriptive only):{" "}
          {full.map((m) => `${m.label} ${num(m.cv.mean_f1)} ± ${num(m.cv.std_f1)} (folds ${m.cv.fold_f1.map((x) => x.toFixed(2)).join(", ")})`).join("; ")}.
        </p>
      </Section>

      <Section id="pr" title="Precision–recall curves (test)" note="Solid: full URL features. Dashed: host-only features. The metrics table above is the text equivalent (AP column).">
        <PRChart models={run.models.filter((m) => m.feature_set === "full" || m.feature_set === "host_only")} />
      </Section>

      <Section id="host-vs-full" title="Host-only vs full URL at the common FPR target" note={`Thresholds chosen on validation for a ${pct(run.comparisons.be03_host_vs_full.fpr_target, 0)} false-positive rate; achieved test rates shown.`}>
        <TableScroll label="Host-only and full URL comparison">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-800">
                {["Configuration", "Threshold", "Val FPR", "Test FPR", "Test recall", "Test precision", "TP", "FP"].map((h) => (
                  <th key={h} scope="col" className={th}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {run.comparisons.be03_host_vs_full.rows.map((r) => (
                <tr key={r.configuration_id} className="border-b border-slate-800/60">
                  <th scope="row" className={`${th} text-slate-200`}>
                    {r.configuration_id}
                  </th>
                  {r.note && r.threshold == null ? (
                    <td colSpan={7} className="px-2 text-slate-400">
                      {r.note}
                    </td>
                  ) : (
                    <>
                      <td className={td}>{num(r.threshold)}</td>
                      <td className={td}>{pct(r.val_fpr)}</td>
                      <td className={td}>{pct(r.test_fpr)}</td>
                      <td className={td}>{num(r.test_recall)}</td>
                      <td className={td}>{num(r.test_precision)}</td>
                      <td className={td}>{r.confusion?.tp.toLocaleString()}</td>
                      <td className={td}>{r.confusion?.fp.toLocaleString()}</td>
                    </>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
        {run.comparisons.be03_host_vs_full.note && <Box title="Unequal alert burden" tone="info">{run.comparisons.be03_host_vs_full.note}</Box>}
      </Section>

      <Section id="ablation" title="Feature-group ablation (test, max validation F1 threshold)" note="Each configuration was retrained with the same split, seed, search grid and threshold rule. Δ is relative to the full feature set of the same model.">
        <TableScroll label="Feature group comparison">
          <table className="w-full min-w-[640px] text-sm">
            <thead>
              <tr className="border-b border-slate-800">
                {["Configuration", "F1", "ΔF1", "Recall", "ΔRecall", "FPR", "ΔFPR (pts)", "ROC-AUC"].map((h) => (
                  <th key={h} scope="col" className={th}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {run.comparisons.ablation.map((r) => (
                <tr key={r.configuration_id} className="border-b border-slate-800/60">
                  <th scope="row" className={`${th} text-slate-200`}>
                    {r.configuration_id}
                  </th>
                  <td className={td}>{num(r.f1)}</td>
                  <td className={td}>{r.delta_f1 == null ? "—" : `${r.delta_f1 >= 0 ? "+" : ""}${r.delta_f1.toFixed(3)}`}</td>
                  <td className={td}>{num(r.recall)}</td>
                  <td className={td}>{r.delta_recall == null ? "—" : `${r.delta_recall >= 0 ? "+" : ""}${r.delta_recall.toFixed(3)}`}</td>
                  <td className={td}>{pct(r.fpr)}</td>
                  <td className={td}>{r.delta_fpr == null ? "—" : `${r.delta_fpr >= 0 ? "+" : ""}${(100 * r.delta_fpr).toFixed(2)}`}</td>
                  <td className={td}>{num(r.roc_auc)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      </Section>

      <Section id="errors" title="Error cases (test, full models)" note="Chosen deterministically by hash rather than cherry-picking. URLs are redacted and defanged; they are not links.">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {Object.entries(run.error_cases).map(([kind, c]) => (
            <div key={kind} className="space-y-2 rounded-xl border border-slate-800 bg-slate-900 p-4 text-sm">
              <h3 className="font-semibold">{kind === "missed_phishing" ? "Missed phishing URL" : "Benign URL flagged"}</h3>
              {c.record_id ? (
                <>
                  <p className="break-all font-mono text-xs text-slate-300">{c.redacted_url}</p>
                  <p className="text-xs text-slate-400">
                    Record {c.record_id} ({c.source}, {c.split}), wrong for {c.selected_from === "both" ? "both models" : "one model"}
                  </p>
                  <ul className="space-y-0.5">
                    {Object.entries(c.models ?? {}).map(([cid, r]) => (
                      <li key={cid} className="font-mono text-xs">
                        {cid}: score {r.score.toFixed(3)} vs threshold {r.threshold.toFixed(3)} → {r.predicted_class}
                      </li>
                    ))}
                  </ul>
                </>
              ) : (
                <p className="text-slate-400">{c.note}</p>
              )}
              <p className="text-xs text-slate-400">
                Totals:{" "}
                {Object.entries(c.totals)
                  .map(([cid, t]) => `${cid} ${t.errors.toLocaleString()} of ${t.of.toLocaleString()}`)
                  .join("; ")}
              </p>
            </div>
          ))}
        </div>
      </Section>

      <Section id="openphish" title="External check: OpenPhish (positive-only)" note="Recent phishing from a second provider. Only recall can be measured: there are no benign URLs, so precision and false-positive rate do not apply.">
        {run.openphish.status !== "measured" ? (
          <Box title="Not run" tone="info">
            {run.openphish.reason}
          </Box>
        ) : (
          <div className="space-y-2 text-sm">
            <p className="text-slate-300">
              Snapshot {run.openphish.snapshot_retrieved_at_utc}: {run.openphish.lines} URLs; excluded {run.openphish.invalid} invalid,{" "}
              {run.openphish.duplicates} duplicates, {run.openphish.removed_url_overlap} overlapping benchmark URLs and{" "}
              {run.openphish.removed_group_overlap} overlapping domain groups. <strong>{run.openphish.eligible} eligible.</strong>
            </p>
            <ul className="font-mono text-xs">
              {Object.entries(run.openphish.models ?? {}).map(([cid, ops]) => (
                <li key={cid}>
                  {cid}:{" "}
                  {Object.entries(ops)
                    .map(([k, v]) => `${OP_LABEL[k]} detected ${v.detected ?? "N/A"} of ${run.openphish.eligible}`)
                    .join("; ")}
                </li>
              ))}
            </ul>
            {run.openphish.group_overlap_diagnostic && (
              <div className="rounded-lg border border-slate-800 p-3">
                <p className="text-slate-300">
                  <strong>Diagnostic, not part of the primary check:</strong> the {run.openphish.group_overlap_diagnostic.n} URLs
                  removed because their domain group also appears in the benchmark ({run.openphish.group_overlap_diagnostic.note}).
                </p>
                <ul className="font-mono text-xs">
                  {Object.entries(run.openphish.group_overlap_diagnostic.models).map(([cid, ops]) => (
                    <li key={cid}>
                      {cid}:{" "}
                      {Object.entries(ops)
                        .map(([k, v]) => `${OP_LABEL[k]} detected ${v.detected ?? "N/A"} of ${run.openphish.group_overlap_diagnostic?.n}`)
                        .join("; ")}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </Section>
    </div>
  );
}

function MetricRow({ label, threshold, m, color }: { label: string; threshold: number | null; m: Metrics; color?: string }) {
  return (
    <tr className="border-b border-slate-800/60">
      <th scope="row" className={`${th} text-slate-200`}>
        {color && <span aria-hidden="true" className="mr-2 inline-block h-2.5 w-2.5 rounded-full" style={{ background: color }} />}
        {label}
      </th>
      <td className={td}>{threshold == null ? "—" : threshold.toFixed(3)}</td>
      <td className={td}>
        <M m={m.precision} />
      </td>
      <td className={td}>
        <M m={m.recall} />
      </td>
      <td className={td}>
        <M m={m.f1} />
      </td>
      <td className={td}>
        <M m={m.mcc} />
      </td>
      <td className={td}>
        <M m={m.fpr} percent />
      </td>
      <td className={td}>
        <M m={m.roc_auc} />
      </td>
      <td className={td}>
        <M m={m.average_precision} />
      </td>
    </tr>
  );
}

function ConfusionMatrix({ title, m }: { title: string; m: Metrics }) {
  const c = m.confusion;
  const cell = "border border-slate-800 px-3 py-2 text-right font-mono tabular-nums";
  return (
    <TableScroll label={`${title} confusion matrix`}>
      <table className="w-full text-sm">
        <caption className="mb-1 text-left text-xs text-slate-400">
          {title}: confusion matrix (n = {m.n.toLocaleString()})
        </caption>
        <thead>
          <tr>
            <td />
            <th scope="col" className={th}>
              Predicted benign
            </th>
            <th scope="col" className={th}>
              Predicted phishing
            </th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <th scope="row" className={th}>
              Actual benign
            </th>
            <td className={cell}>TN {c.tn.toLocaleString()}</td>
            <td className={cell}>FP {c.fp.toLocaleString()}</td>
          </tr>
          <tr>
            <th scope="row" className={th}>
              Actual phishing
            </th>
            <td className={cell}>FN {c.fn.toLocaleString()}</td>
            <td className={cell}>TP {c.tp.toLocaleString()}</td>
          </tr>
        </tbody>
      </table>
    </TableScroll>
  );
}

function PRChart({ models }: { models: EvaluatedModel[] }) {
  return (
    <div className="h-80 w-full rounded-xl border border-slate-800 bg-slate-900 p-3" role="img" aria-label="Precision-recall curves on the test partition. Values are in the metrics table.">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart margin={{ top: 8, right: 16, bottom: 20, left: 4 }}>
          <CartesianGrid stroke="#dedbd2" />
          <XAxis type="number" dataKey="recall" domain={[0, 1]} stroke="#716e66" tick={{ fill: "#635f57", fontSize: 12 }} label={{ value: "Recall", position: "insideBottom", offset: -10, fill: "#635f57" }} />
          <YAxis type="number" dataKey="precision" domain={[0, 1]} stroke="#716e66" tick={{ fill: "#635f57", fontSize: 12 }} label={{ value: "Precision", angle: -90, position: "insideLeft", fill: "#635f57" }} />
          <Tooltip
            contentStyle={{ background: "#fffefa", border: "1px solid #cdc9bf", color: "#24231f", fontSize: 12 }}
            formatter={(v) => (typeof v === "number" ? v.toFixed(3) : String(v))}
            labelFormatter={(l) => `Recall ${typeof l === "number" ? l.toFixed(3) : l}`}
          />
          <Legend wrapperStyle={{ color: "#484640", fontSize: 12, paddingTop: 8 }} verticalAlign="top" />
          {models.map((m) => (
            <Line
              key={m.configuration_id}
              data={m.curves.test?.pr ?? []}
              dataKey="precision"
              name={m.label}
              type="stepAfter"
              dot={false}
              strokeWidth={2}
              stroke={FAMILY_COLOR[m.family]}
              strokeDasharray={m.feature_set === "host_only" ? "6 4" : undefined}
              isAnimationActive={false}
            />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
