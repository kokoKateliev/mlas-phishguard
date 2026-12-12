"use client";

import { useId, useState } from "react";
import type { components } from "@/api/schema";

export type Reason = components["schemas"]["Reason"];

/** The warning signs of an email (rule reasons), shown with its highest-scoring flagged link only. */
export function emailWarnings(reasons?: Reason[] | null): Reason[] {
  return (reasons ?? []).filter((r) => r.source === "rule");
}

/**
 * Why one link was flagged, collapsed by default behind a toggle button.
 * Model reasons: the URL features that pushed its score up most (SHAP). Warning signs: checks on the email that never change the verdict.
 */
export function Reasons({ reasons, warnings, note }: { reasons?: Reason[] | null; warnings?: Reason[] | null; note?: string | null }) {
  const [open, setOpen] = useState(false);
  const panelId = useId();
  const model = (reasons ?? []).filter((r) => r.source !== "rule");
  const rules = [...(reasons ?? []).filter((r) => r.source === "rule"), ...(warnings ?? [])];
  if (!model.length && !rules.length) return null;
  return (
    <div className="reasons text-sm">
      <button type="button" className="guard-text-button" aria-expanded={open} aria-controls={panelId} onClick={() => setOpen(!open)}>
        {open ? "Hide" : "Show"} why it was flagged <span aria-hidden="true">{open ? "⌃" : "⌄"}</span>
      </button>
      <div id={panelId} hidden={!open} className="mt-2 space-y-2">
        {model.length > 0 && (
          <ul className="list-disc space-y-0.5 pl-5">
            {model.map((r) => <li key={`${r.source}-${r.key}`}>{r.text}</li>)}
          </ul>
        )}
        {rules.length > 0 && (
          <div>
            <p className="font-medium">Warning signs in the email</p>
            <ul className="list-disc space-y-0.5 pl-5">
              {rules.map((r) => <li key={`${r.source}-${r.key}`}>{r.text}</li>)}
            </ul>
          </div>
        )}
        <p className="text-xs text-slate-400">
          {model.some((r) => r.source === "model") && "The first reasons are the URL features that pushed the model's score up the most (SHAP). "}
          {rules.length > 0 && "Warning signs are separate checks on the email and never change the verdict."}
          {note ? ` ${note}` : ""}
        </p>
      </div>
    </div>
  );
}
