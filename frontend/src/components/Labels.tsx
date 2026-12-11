"use client";

// The user's own link labels (safe / phishing), stored by the API on this
// computer only, and the Inbox model trained on them (ml.email_adapt, inbox-1).
import { useEffect, useId, useState, useSyncExternalStore } from "react";

import { api, type InboxModelJob, type LinkLabel } from "@/api/client";

type Labels = Record<string, "safe" | "phishing">;
let state: { labels: Labels; safe: number; phishing: number; min: number; loaded: boolean; error: string | null } = {
  labels: {},
  safe: 0,
  phishing: 0,
  min: 20,
  loaded: false,
  error: null,
};
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());
const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => listeners.delete(l);
};
let loading = false;

async function load() {
  if (loading) return;
  loading = true;
  const r = await api.linkLabels();
  loading = false;
  state = r.ok
    ? { labels: r.data.labels, safe: r.data.safe, phishing: r.data.phishing, min: r.data.min_for_training, loaded: true, error: null }
    : { ...state, loaded: true, error: "Could not load your labels." };
  emit();
}

export async function setLabels(urls: string[], label: LinkLabel) {
  const r = await api.setLinkLabels(urls.slice(0, 500).map((url) => ({ url, label })));
  if (r.ok) state = { ...state, labels: r.data.labels, safe: r.data.safe, phishing: r.data.phishing, error: null };
  else state = { ...state, error: "Could not save the label." };
  emit();
}

export function useLinkLabels() {
  const s = useSyncExternalStore(subscribe, () => state, () => state);
  useEffect(() => {
    if (!state.loaded) void load();
  }, []);
  return s;
}

export function LabelButtons({ url }: { url: string }) {
  const { labels, error } = useLinkLabels();
  const cur = labels[url];
  const btn = "px-2.5 py-1.5 text-sm underline-offset-4 hover:underline aria-pressed:font-semibold aria-pressed:underline";
  return (
    <span className="inline-flex gap-1" role="group" aria-label="Your label for this link">
      <button
        type="button"
        aria-pressed={cur === "safe"}
        className={`${btn} ${cur === "safe" ? "text-emerald-100" : "text-slate-300"}`}
        onClick={() => void setLabels([url], cur === "safe" ? "none" : "safe")}
      >
        Safe
      </button>
      <button
        type="button"
        aria-pressed={cur === "phishing"}
        className={`${btn} ${cur === "phishing" ? "text-red-100" : "text-slate-300"}`}
        onClick={() => void setLabels([url], cur === "phishing" ? "none" : "phishing")}
      >
        Phishing
      </button>
      {cur && <small className="self-center text-slate-400" role="status">Saved as {cur}</small>}
      {error && <small className="self-center text-red-200" role="status">{error}</small>}
    </span>
  );
}

export function MarkAllSafe({ urls }: { urls: string[] }) {
  const { labels } = useLinkLabels();
  if (urls.length < 2 || urls.every((u) => labels[u] === "safe")) return null;
  return (
    <button
      type="button"
      className="px-2 py-1.5 text-sm text-slate-300 underline-offset-4 hover:underline"
      onClick={() => void setLabels(urls, "safe")}
    >
      Mark these {urls.length} links safe
    </button>
  );
}

type Held = { n: number; flagged: number; rate: number | null };
type Report = {
  labels: { safe: number; phishing: number; domains: number };
  models: Record<string, { held_out?: { safe_flagged: { before: Held; after: Held }; phishing_detected: { before: Held; after: Held } } }>;
};

export function LabelsPanel() {
  const id = useId();
  const s = useLinkLabels();
  const [job, setJob] = useState<InboxModelJob | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api.inboxModelJob().then((r) => r.ok && setJob(r.data));
  }, []);
  useEffect(() => {
    if (job?.status !== "running") return;
    const t = setInterval(() => void api.inboxModelJob().then((r) => r.ok && setJob(r.data)), 3000);
    return () => clearInterval(t);
  }, [job?.status]);

  const total = s.safe + s.phishing;
  const rep = job?.report as Report | undefined | null;
  const held = rep ? Object.values(rep.models).find((m) => m.held_out)?.held_out : undefined;
  return (
    <section aria-labelledby={`${id}-h`} className="space-y-2 rounded-xl border border-slate-800 p-4">
      <h2 id={`${id}-h`} className="text-lg font-semibold">Teach the Inbox</h2>
      <p className="text-sm text-slate-400">
        Mark links in your scan results as <strong>Safe</strong> or <strong>Phishing</strong>. A marked link takes your label at once. With{" "}
        {s.min} or more labels you can train your own Inbox model, which learns from them and applies to links you have not marked. Labels and
        the model stay on this computer.
      </p>
      <p className="text-sm">
        {s.safe} safe · {s.phishing} phishing
        {s.error && <span className="ml-2 text-red-300">{s.error}</span>}
      </p>
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          disabled={total < s.min || job?.status === "running"}
          className="rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800 disabled:opacity-50"
          onClick={async () => {
            setError(null);
            const r = await api.inboxModelTrain();
            if (r.ok) setJob(r.data);
            else setError(("error" in r && r.error?.message) || "Could not start training.");
          }}
        >
          {job?.status === "running" ? "Training…" : "Train my Inbox model"}
        </button>
        {total < s.min && <span className="text-sm text-slate-400">{s.min - total} more label(s) needed.</span>}
        {error && <span role="alert" className="text-sm text-red-300">{error}</span>}
      </div>
      {job?.status === "running" && (
        <p role="status" className="text-sm text-slate-400">
          Training on {job.labels} labels. This takes a few minutes. {job.progress?.at(-1)}
        </p>
      )}
      {job?.status === "failed" && <p role="alert" className="text-sm text-red-300">Training failed: {job.error}</p>}
      {job?.status === "complete" && (
        <div role="status" className="space-y-1 text-sm text-slate-300">
          <p>
            Done. Choose <span className="font-mono">rf-full-inbox</span> as the Inbox model to use it.
          </p>
          {held && (
            <p className="text-slate-400">
              Check on labels the model did not see (grouped by domain): safe links flagged {held.safe_flagged.before.flagged} →{" "}
              {held.safe_flagged.after.flagged} of {held.safe_flagged.before.n}
              {held.phishing_detected.before.n > 0 &&
                `; phishing links caught ${held.phishing_detected.before.flagged} → ${held.phishing_detected.after.flagged} of ${held.phishing_detected.before.n}`}
              .
            </p>
          )}
        </div>
      )}
    </section>
  );
}
