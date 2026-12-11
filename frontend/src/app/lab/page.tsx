import { Lab } from "@/components/Lab";

export const metadata = { title: "Offline Lab · PhishGuard" };

export default function LabPage() {
  return (
    <div className="tool-section space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Offline Robustness Lab</h1>
        <p className="mt-1 text-sm text-slate-400">
          Versioned synthetic suites on reserved .example and .test domains, scored offline against the baseline and defended models.
        </p>
      </div>
      <Lab />
    </div>
  );
}
