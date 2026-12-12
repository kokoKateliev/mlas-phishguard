import type { components } from "@/api/schema";

export type Reason = components["schemas"]["Reason"];

/** Plain-language reasons: model reasons (what pushed the link's score up) and warning signs (never change the verdict). */
export function Reasons({ reasons, flagged, note, compact = false }: {
  reasons?: Reason[] | null;
  flagged: boolean;
  note?: string | null;
  compact?: boolean;
}) {
  const list = reasons ?? [];
  const model = list.filter((r) => r.source !== "rule");
  const rules = list.filter((r) => r.source === "rule");
  if (!model.length && !rules.length) return null;
  return (
    <div className={`reasons space-y-2 text-sm ${compact ? "" : "rounded-md border border-slate-800 px-3 py-2"}`}>
      {model.length > 0 && (
        <div>
          <p className="font-medium">{flagged ? "Why it was flagged" : "What raised the score"}</p>
          <ul className="list-disc space-y-0.5 pl-5">
            {model.map((r) => <li key={`${r.source}-${r.key}`}>{r.text}</li>)}
          </ul>
        </div>
      )}
      {rules.length > 0 && (
        <div>
          <p className="font-medium">Warning signs{flagged ? "" : " (these did not decide the result)"}</p>
          <ul className="list-disc space-y-0.5 pl-5">
            {rules.map((r) => <li key={`${r.source}-${r.key}`}>{r.text}</li>)}
          </ul>
        </div>
      )}
      {!compact && (
        <p className="text-xs text-slate-400">
          {model.some((r) => r.source === "model") && "The first reasons are the URL features that pushed the model's score up the most (SHAP). "}
          Warning signs are separate checks on the email and never change the verdict.{note ? ` ${note}` : ""}
        </p>
      )}
    </div>
  );
}
