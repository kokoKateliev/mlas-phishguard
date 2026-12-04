export const metadata = { title: "Analytics · PhishGuard" };

export default function AnalyticsPage() {
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">Analytics</h1>
      <section className="rounded-xl border border-dashed border-slate-700 p-8 text-center">
        <h2 className="text-lg font-semibold">No measured evaluation runs yet</h2>
        <p className="mx-auto mt-2 max-w-prose text-sm text-slate-400">
          Model comparisons appear here once saved evaluation runs exist (milestone M3). Placeholder numbers are never
          shown in their place.
        </p>
      </section>
    </div>
  );
}
