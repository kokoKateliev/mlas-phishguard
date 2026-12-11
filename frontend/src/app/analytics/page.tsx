import { Analytics } from "@/components/Analytics";

export const metadata = { title: "Analytics · PhishGuard" };

export default function AnalyticsPage() {
  return (
    <div className="tool-section space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Analytics</h1>
        <p className="mt-1 text-sm text-slate-400">
          Saved, measured evaluation runs. Every number here comes from a run file and can be rebuilt from its saved
          predictions.
        </p>
      </div>
      <Analytics />
    </div>
  );
}
