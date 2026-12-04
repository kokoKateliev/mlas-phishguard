export const metadata = { title: "Offline Lab · PhishGuard" };

export default function LabPage() {
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">Offline Robustness Lab</h1>
      <p role="note" className="rounded-md border border-amber-500/50 bg-amber-950/30 px-3 py-2 text-sm text-amber-200">
        <strong>Synthetic offline experiment.</strong> Results describe model behaviour on fixed reserved-domain
        fixtures, not real-world phishing evasion.
      </p>
      <section className="rounded-xl border border-dashed border-slate-700 p-8 text-center">
        <h2 className="text-lg font-semibold">No fixture suites available yet</h2>
        <p className="mx-auto mt-2 max-w-prose text-sm text-slate-400">
          The approved suites and the bounded runner arrive in milestone M4.
        </p>
      </section>
    </div>
  );
}
