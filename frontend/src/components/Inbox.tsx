"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { api, groupModels, type InboxEmailResult, type InboxScanResponse, type ModelInfo } from "@/api/client";
import { LabelButtons, LabelsPanel, MarkAllSafe } from "@/components/Labels";
import { Mailbox, TrustedDomainsEditor, defaultInboxModel } from "@/components/Mailbox";

const MAX_FILES = 20;
const MAX_FILE_BYTES = 5 * 1024 * 1024;

type Status =
  | { kind: "idle" }
  | { kind: "reading" }
  | { kind: "scanning"; count: number }
  | { kind: "done"; result: InboxScanResponse }
  | { kind: "error"; title: string; text?: string };

function toBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

const VERDICT: Record<InboxEmailResult["verdict"], { label: string; cls: string; icon: string }> = {
  flagged: { label: "Link flagged as phishing", cls: "border-red-500/60 bg-red-950/40 text-red-200", icon: "⚠" },
  not_flagged: { label: "No link flagged", cls: "border-emerald-600/50 bg-emerald-950/30 text-emerald-200", icon: "✓" },
  no_links: { label: "No links to check", cls: "border-slate-600 bg-slate-900 text-slate-300", icon: "–" },
  unreadable: { label: "Could not read this file", cls: "border-amber-500/50 bg-amber-950/30 text-amber-200", icon: "!" },
};

function EmailCard({ e, threshold }: { e: InboxEmailResult; threshold: number }) {
  const v = VERDICT[e.verdict];
  return (
    <li className="space-y-2 rounded-lg border border-slate-800 p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="truncate font-medium">{e.subject || <span className="text-slate-400">(no subject)</span>}</p>
          <p className="truncate text-xs text-slate-400">
            {e.sender ?? "unknown sender"}
            {e.date ? ` · ${e.date}` : ""} · {e.filename}
          </p>
        </div>
        <span className={`shrink-0 rounded-md border px-2 py-0.5 text-sm ${v.cls}`}>
          <span aria-hidden="true">{v.icon} </span>
          {v.label}
        </span>
      </div>
      {e.status === "ok" && (
        <p className="text-sm text-slate-400">
          {e.links_flagged} of {e.links_scored} assessed links flagged
          {e.max_score != null && ` · highest score ${e.max_score.toFixed(3)} (threshold ${threshold.toFixed(3)})`}
          {e.links_not_assessed > 0 && ` · ${e.links_not_assessed} tracking or trusted link(s) not assessed`}
          {e.verdict_raw === "flagged" && e.verdict !== "flagged" && " · the raw model alone would have flagged it"}
          {e.anchor_mismatches > 0 && ` · ${e.anchor_mismatches} link(s) whose text shows a different address`}
          {e.links_truncated && " · only the first 100 links were checked"}
          {e.attachments.length > 0 && ` · ${e.attachments.length} attachment(s) not checked`}
        </p>
      )}
      {e.verdict === "flagged" && <MarkAllSafe urls={e.links.filter((l) => l.predicted_class === "phishing").map((l) => l.url)} />}
      {e.links.length > 0 && (
        <details open={e.verdict === "flagged"}>
          <summary className="cursor-pointer text-sm text-slate-300">Links ({e.links.length})</summary>
          <div className="mt-2 overflow-x-auto">
            <table className="w-full text-sm">
              <caption className="sr-only">Links found in {e.filename}, highest score first</caption>
              <thead className="border-b border-slate-800">
                <tr>
                  <th scope="col" className="px-2 py-1.5 text-left font-medium text-slate-400">Link (not clickable)</th>
                  <th scope="col" className="px-2 py-1.5 text-left font-medium text-slate-400">Score</th>
                  <th scope="col" className="px-2 py-1.5 text-left font-medium text-slate-400">Result</th>
                </tr>
              </thead>
              <tbody>
                {e.links.map((l, i) => (
                  <tr key={`${l.url}-${i}`} className="border-b border-slate-900 align-top last:border-0">
                    <td className="max-w-xl px-2 py-1.5">
                      <span className="break-all font-mono text-xs">{l.url}</span>
                      {l.policy_note && <span className="block text-xs text-slate-400">{l.policy_note}</span>}
                      {l.destination && <span className="block break-all font-mono text-xs text-slate-500">→ {l.destination}</span>}
                      {l.anchor_text && (
                        <span className={`block text-xs ${l.anchor_mismatch ? "text-amber-300" : "text-slate-500"}`}>
                          {l.anchor_mismatch ? "⚠ shown as: " : "shown as: "}
                          {l.anchor_text}
                        </span>
                      )}
                    </td>
                    <td className="px-2 py-1.5 tabular-nums">{l.positive_score != null ? l.positive_score.toFixed(3) : "—"}</td>
                    <td className="px-2 py-1.5">
                      {l.status === "invalid" ? (
                        <span className="text-slate-400">Not scored ({l.reason})</span>
                      ) : l.policy === "tracking" ? (
                        <span className="text-slate-400">Not assessed (tracking)</span>
                      ) : l.policy === "trusted" ? (
                        <span className="text-slate-400">Trusted domain</span>
                      ) : l.predicted_class === "phishing" ? (
                        <span className="text-red-300">⚠ Phishing</span>
                      ) : (
                        <span className="text-slate-300">Not flagged</span>
                      )}
                      {l.status === "scored" && (
                        <span className="mt-1 block">
                          <LabelButtons url={l.url} />
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </li>
  );
}

export function Inbox() {
  const fileId = useId();
  const modelId = useId();
  const input = useRef<HTMLInputElement>(null);
  const [models, setModels] = useState<ModelInfo[] | null>(null);
  const [backendDown, setBackendDown] = useState(false);
  const [model, setModel] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [status, setStatus] = useState<Status>({ kind: "idle" });

  const load = useCallback(async () => {
    const r = await api.models();
    if (!r.ok) {
      setBackendDown(r.kind === "backend_unavailable");
      setModels([]);
      return;
    }
    setModels(r.data.models);
    setModel((cur) => cur || defaultInboxModel(r.data.models));
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load]);

  function pick(list: FileList | null) {
    if (!list) return;
    const chosen = Array.from(list);
    const tooBig = chosen.filter((f) => f.size > MAX_FILE_BYTES);
    if (chosen.length > MAX_FILES) {
      setStatus({ kind: "error", title: `Choose at most ${MAX_FILES} emails at a time.` });
      return;
    }
    if (tooBig.length) {
      setStatus({ kind: "error", title: "Some files are larger than 5 MB", text: tooBig.map((f) => f.name).join(", ") });
      return;
    }
    setFiles(chosen);
    setStatus({ kind: "idle" });
  }

  async function scan() {
    setStatus({ kind: "reading" });
    const emails = await Promise.all(files.map(async (f) => ({ filename: f.name, content_base64: toBase64(await f.arrayBuffer()) })));
    setStatus({ kind: "scanning", count: emails.length });
    const r = await api.inboxScan(model, emails);
    if (r.ok) setStatus({ kind: "done", result: r.data });
    else if (r.kind === "backend_unavailable") setStatus({ kind: "error", title: "Cannot reach the PhishGuard API", text: "Start it and try again." });
    else setStatus({ kind: "error", title: "The scan did not complete", text: "error" in r ? r.error?.message : undefined });
  }

  if (models === null) return <p role="status" className="text-sm text-slate-400">Loading models…</p>;
  if (backendDown)
    return (
      <div role="alert" className="rounded-md border border-red-500/50 bg-red-950/30 px-3 py-2 text-sm text-red-200">
        <p className="font-medium">Cannot reach the PhishGuard API</p>
        <p>Start it, then reload this page.</p>
      </div>
    );

  const busy = status.kind === "reading" || status.kind === "scanning";
  const result = status.kind === "done" ? status.result : null;
  const flagged = result?.emails.filter((e) => e.verdict === "flagged").length ?? 0;

  return (
    <div className="space-y-6">
      <Mailbox models={models} />
      <LabelsPanel />
      <TrustedDomainsEditor />
      <section aria-label="Upload emails" className="space-y-4 rounded-xl border border-slate-800 p-4">
        <h2 className="text-lg font-semibold">Upload .eml files</h2>
        <div className="flex flex-wrap items-end gap-4">
          <div className="space-y-1.5">
            <label htmlFor={fileId} className="block text-sm font-medium">
              Emails (.eml, up to {MAX_FILES})
            </label>
            <input
              ref={input}
              id={fileId}
              type="file"
              accept=".eml,message/rfc822"
              multiple
              onChange={(e) => pick(e.target.files)}
              className="block text-sm file:mr-3 file:rounded-md file:border-0 file:bg-slate-800 file:px-3 file:py-2 file:text-slate-200"
            />
          </div>
          <div className="min-w-56 space-y-1.5">
            <label htmlFor={modelId} className="block text-sm font-medium">
              Model
            </label>
            <select
              id={modelId}
              value={model}
              onChange={(e) => setModel(e.target.value)}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            >
              {groupModels(models).map((g) => (
                <optgroup key={g.label} label={g.label}>
                  {g.models.map((m) => (
                    <option key={m.configuration_id} value={m.configuration_id} disabled={!m.available}>
                      {m.label}
                      {m.available ? "" : " (unavailable)"}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
          </div>
          <button
            type="button"
            onClick={scan}
            disabled={busy || files.length === 0 || !model}
            className="rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50"
          >
            {busy ? "Scanning…" : `Scan ${files.length || ""} email${files.length === 1 ? "" : "s"}`}
          </button>
        </div>
        <p className="text-xs text-slate-400">
          To save an email as .eml: in Outlook, drag it to a folder or use File › Save As; in Gmail, open it and choose ⋮ › Download message; in
          Thunderbird, File › Save As.
        </p>
        {busy && (
          <p role="status" className="text-sm text-slate-400">
            {status.kind === "reading" ? "Reading files…" : `Scoring the links in ${status.count} email(s)…`}
          </p>
        )}
        {status.kind === "error" && (
          <div role="alert" className="rounded-md border border-red-500/50 bg-red-950/30 px-3 py-2 text-sm text-red-200">
            <p className="font-medium">{status.title}</p>
            {status.text && <p>{status.text}</p>}
          </div>
        )}
      </section>

      {result && (
        <section aria-labelledby="inbox-results" className="space-y-3">
          <h2 id="inbox-results" className="text-lg font-semibold">
            {flagged} of {result.emails.length} email{result.emails.length === 1 ? "" : "s"} with a flagged link
          </h2>
          {result.mock && (
            <p role="note" className="rounded-md border border-amber-500/50 bg-amber-950/30 px-3 py-2 text-sm text-amber-200">
              <strong>Mock model.</strong> These scores are not measurements.
            </p>
          )}
          <p className="text-sm text-slate-400">
            Model {result.model_version}. Email policy {result.policy}: tracking links that hide their destination are not assessed, known redirect
            links are unwrapped, and links are flagged at threshold {result.threshold.toFixed(3)}. Without these rules,{" "}
            {result.emails.filter((e) => e.verdict_raw === "flagged").length} of {result.emails.length} would be flagged. {result.limitation}
          </p>
          <ul className="space-y-3">
            {result.emails.map((e, i) => (
              <EmailCard key={`${e.filename}-${i}`} e={e} threshold={result.threshold} />
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
