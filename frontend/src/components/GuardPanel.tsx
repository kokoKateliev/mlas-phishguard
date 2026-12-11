"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { api, type MailboxAlert, type ModelInfo } from "@/api/client";
import { GuardHelmet } from "@/components/GuardHelmet";
import { LabelButtons, MarkAllSafe } from "@/components/Labels";
import { Mailbox, alertKey } from "@/components/Mailbox";
import { VerdictLegend } from "@/components/VerdictLegend";

const PANEL_ID = "guard-mailbox-panel";
const REVIEWED = "phishguard.guard.reviewed";

function openPanel() {
  const panel = document.getElementById(PANEL_ID) as HTMLDialogElement | null;
  if (panel && !panel.open) panel.showModal();
}

export function OpenGuardButton() {
  return <button type="button" className="ink-button" aria-haspopup="dialog" aria-controls={PANEL_ID} onClick={openPanel}>Open the Guard</button>;
}

function readReviewed() {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(REVIEWED) ?? "[]");
    if (Array.isArray(saved)) return new Set<string>(saved.filter((key) => typeof key === "string"));
  } catch {
    // Alerts can still be reviewed in the current page if storage is unavailable.
  }
  return new Set<string>();
}

export function GuardPanel() {
  const [models, setModels] = useState<ModelInfo[]>([]);
  const [loadingModels, setLoadingModels] = useState(true);
  const [alerts, setAlerts] = useState<MailboxAlert[]>([]);
  const [reviewed, setReviewed] = useState<Set<string>>(new Set());
  const reviewedRef = useRef(new Set<string>());
  const launcher = useRef<HTMLButtonElement>(null);
  const returnToPanel = useRef(false);
  const [selected, setSelected] = useState<MailboxAlert | null>(null);
  const unread = alerts.filter((alert) => !reviewed.has(alertKey(alert)));

  const loadModels = useCallback(() => {
    void api.models().then((result) => {
      if (result.ok) setModels(result.data.models);
    }).finally(() => setLoadingModels(false));
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(loadModels, 0);
    return () => window.clearTimeout(timer);
  }, [loadModels]);

  const updateAlerts = useCallback((list: MailboxAlert[]) => {
    const combined = new Set([...reviewedRef.current, ...readReviewed()]);
    reviewedRef.current = combined;
    setReviewed(combined);
    setAlerts(list);
  }, []);

  const review = useCallback((alert: MailboxAlert) => {
    const panel = document.getElementById(PANEL_ID) as HTMLDialogElement | null;
    returnToPanel.current = !!panel?.open;
    if (panel?.open) panel.close();
    const seen = new Set([...readReviewed(), ...reviewedRef.current, alertKey(alert)].slice(-500));
    reviewedRef.current = seen;
    setReviewed(seen);
    try { localStorage.setItem(REVIEWED, JSON.stringify([...seen])); } catch {}
    setSelected(alert);
  }, []);

  return (
    <>
      <div className="guard-dock">
        <button ref={launcher} type="button" className="guard-launcher" aria-label="Open the Guard mailbox panel" title="Open the Guard"
          aria-haspopup="dialog" aria-controls={PANEL_ID} onClick={() => { openPanel(); loadModels(); }}>
          <GuardHelmet />
        </button>
        {unread.length > 0 && (
          <button type="button" className="guard-badge" aria-haspopup="dialog" aria-label={`Review newest alert, ${unread.length} unread`}
            title="Review newest alert" onClick={() => review(unread[0])}>{unread.length > 99 ? "99+" : unread.length}</button>
        )}
        <span className="sr-only" role="status">{unread.length === 0 ? "" : `${unread.length} new suspicious email ${unread.length === 1 ? "alert" : "alerts"}`}</span>
      </div>
      <dialog id={PANEL_ID} className="guard-dialog" aria-labelledby="guard-panel-title"
        onClick={(event) => { if (event.currentTarget === event.target) event.currentTarget.close(); }}>
        <div className="guard-dialog-inner">
          <header className="guard-dialog-heading">
            <h2 id="guard-panel-title">The Guard</h2>
            <form method="dialog"><button className="guard-text-button" aria-label="Close the Guard">Close</button></form>
          </header>
          <Mailbox models={models} loadingModels={loadingModels} alerts={alerts} reviewed={reviewed} onAlerts={updateAlerts} onReview={review} onOpen={openPanel} />
        </div>
      </dialog>
      {selected && <AlertDialog key={alertKey(selected)} summary={selected} onClose={() => {
        setSelected(null);
        if (returnToPanel.current) openPanel();
        else launcher.current?.focus();
      }} />}
    </>
  );
}

function AlertDialog({ summary, onClose }: { summary: MailboxAlert; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [saved, setSaved] = useState<MailboxAlert | null>(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const node = dialog.current;
    if (node && !node.open) node.showModal();
  }, []);

  useEffect(() => {
    let current = true;
    async function load() {
      try {
        const result = await api.mailboxAlert(summary.id);
        if (!current) return;
        if (result.ok && alertKey(result.data) === alertKey(summary)) setSaved(result.data);
        else setFailed(true);
      } catch {
        if (current) setFailed(true);
      }
    }
    void load();
    return () => { current = false; };
  }, [summary, attempt]);

  const alert = saved ?? summary;
  return (
    <dialog ref={dialog} className="guard-alert-dialog" aria-labelledby="guard-alert-title" onClose={onClose}
      onClick={(event) => { if (event.currentTarget === event.target) event.currentTarget.close(); }}>
      <div className="guard-dialog-inner">
        <header className="guard-dialog-heading">
          <h2 id="guard-alert-title">Suspicious email</h2>
          <form method="dialog"><button className="guard-text-button" aria-label="Close alert">Close</button></form>
        </header>
        <p className="mt-4 break-words text-lg font-semibold">{alert.subject || "Email without a subject"}</p>
        <p className="break-words text-sm text-slate-400">{alert.sender || "Unknown sender"}{alert.date ? ` · ${alert.date}` : ""}</p>
        <p className="mt-3 text-sm text-slate-400">If the email asks you to sign in or pay, visit the service through your usual app or bookmark.</p>
        {!saved && !failed && <p className="mt-3 text-sm" role="status">Loading model results…</p>}
        {failed && <p className="mt-3 text-sm text-red-200" role="alert">Could not load the saved model results.{" "}
          <button type="button" className="guard-text-button" onClick={() => { setFailed(false); setAttempt(attempt + 1); }}>Try again</button>
        </p>}
        <ol className="guard-diagnostics-list">
          {alert.flagged_links?.map((link, index) => (
            <li key={`${link.url}-${index}`}>
              <h3 className="text-xl">{alert.flagged_links && alert.flagged_links.length > 1 ? `Suspicious link ${index + 1}` : "Suspicious link"}</h3>
              <p className="my-2 break-all font-mono text-sm">{link.url}</p>
              {link.anchor_text && <p className="text-sm break-words"><span className="text-slate-400">Text in the email:</span> {link.anchor_text}{link.anchor_mismatch ? " (shows a different address)" : ""}</p>}
              {link.destination && <p className="text-sm break-all"><span className="text-slate-400">Destination checked:</span> {link.destination}</p>}
              {!!link.diagnostics?.length ? (
                <div className="my-3">
                  <VerdictLegend />
                  <div className="overflow-x-auto">
                  <table className="scan-diagnostics w-full text-left text-sm">
                    <caption className="sr-only">Phishing model results for this link</caption>
                    <thead><tr><th scope="col">Model</th><th scope="col">Result</th><th scope="col">Score</th><th scope="col">Threshold</th></tr></thead>
                    <tbody>{link.diagnostics.map((row) => (
                      <tr key={row.configuration_id}>
                        <th scope="row" className="font-medium">{row.label}</th>
                        <td className={row.flagged ? "text-red-200" : "text-slate-400"}>{row.flagged ? "Suspicious" : "Not flagged"}</td>
                        <td>{row.score.toFixed(3)}</td><td>{row.threshold.toFixed(3)}</td>
                      </tr>
                    ))}</tbody>
                  </table>
                  </div>
                </div>
              ) : saved && <p className="my-3 text-sm text-slate-400">There are no saved model results for this link.</p>}
              <LabelButtons url={link.url} />
            </li>
          ))}
        </ol>
        <MarkAllSafe urls={(alert.flagged_links ?? []).map((link) => link.url)} />
      </div>
    </dialog>
  );
}
