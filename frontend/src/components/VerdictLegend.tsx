export function VerdictLegend() {
  return (
    <dl className="mb-3 grid gap-1 text-xs leading-relaxed text-slate-400" aria-label="What the results mean">
      <div>
        <dt className="inline font-semibold text-red-200">Suspicious</dt>{" "}
        <dd className="inline">The score reached or exceeded the model’s threshold for possible phishing.</dd>
      </div>
      <div>
        <dt className="inline font-semibold text-slate-100">Not flagged</dt>{" "}
        <dd className="inline">The score was below the threshold. The link can still be unsafe.</dd>
      </div>
    </dl>
  );
}
