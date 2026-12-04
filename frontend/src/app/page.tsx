import { Scanner } from "@/components/Scanner";

export default function ScannerPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Scanner</h1>
        <p className="mt-1 text-sm text-slate-400">
          Estimate phishing risk from a URL&apos;s text: host, path and query. The page is never visited.
        </p>
      </div>
      <Scanner />
    </div>
  );
}
