"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";
import {
  api,
  groupModels,
  type ApiFailure,
  type MailboxAlert,
  type MailboxStatus,
  type ModelInfo,
} from "@/api/client";
import { useLinkLabels } from "@/components/Labels";

const PROVIDERS = [
  { id: "gmail", label: "Gmail", host: "imap.gmail.com", help: "Turn on 2-Step Verification in your Google account first." },
  { id: "outlook", label: "Outlook", host: "", help: "Use the same email address when Microsoft asks you to choose an account." },
  { id: "yahoo", label: "Yahoo Mail", host: "imap.mail.yahoo.com", help: "Create an app password under Account security › Generate app password." },
  { id: "icloud", label: "iCloud Mail", host: "imap.mail.me.com", help: "Create an app-specific password at account.apple.com." },
  { id: "other", label: "Other (IMAP over TLS)", host: "", help: "Use your provider's IMAP server and an app password if it offers one." },
] as const;

const OUTLOOK_STATE = "phishguard.outlook.state";
const ALERT_PAGE_SIZE = 6;
const ALERT_FILTERS = ["All", "New", "Review", "Reviewed"] as const;
type AlertFilter = (typeof ALERT_FILTERS)[number];

const INTERVALS = [
  { s: 60, label: "every minute" },
  { s: 300, label: "every 5 minutes" },
  { s: 900, label: "every 15 minutes" },
];

// Prefer the Random Forest with platform features (catches more phishing), then the original Random Forest.
export function defaultInboxModel(models: ModelInfo[]): string {
  const ok = models.filter((m) => m.available);
  const byId = (id: string) => ok.find((m) => m.configuration_id === id);
  return (byId("rf-full-inbox") ?? byId("rf-full-platform") ?? byId("rf-full") ?? groupModels(ok).flatMap((g) => g.models)[0])?.configuration_id ?? "";
}

export function TrustedDomainsEditor() {
  const id = useId();
  const [domains, setDomains] = useState<string[] | null>(null);
  const [text, setText] = useState("");
  const [saved, setSaved] = useState<string | null>(null);

  useEffect(() => {
    void api.trustedDomains().then((r) => {
      if (r.ok) {
        setDomains(r.data.domains);
        setText(r.data.domains.join("\n"));
      }
    });
  }, []);

  if (domains === null) return null;
  return (
    <section aria-labelledby={`${id}-h`} className="space-y-2 rounded-xl border border-slate-800 p-4">
      <h2 id={`${id}-h`} className="text-lg font-semibold">Trusted domains</h2>
      <p className="text-sm text-slate-400">
        Links to these domains (and their subdomains) are never flagged, for example your university, bank or employer. Add only domains you
        are sure of: a look-alike domain is a different domain and is still checked. Stored on this computer only.
      </p>
      <label htmlFor={`${id}-t`} className="sr-only">Trusted domains, one per line</label>
      <textarea
        id={`${id}-t`}
        rows={4}
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder={"ua.pt\ngithub.com"}
        className="w-full max-w-md rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm"
      />
      <div className="flex items-center gap-3">
        <button
          type="button"
          className="rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800"
          onClick={async () => {
            const r = await api.setTrustedDomains(text.split(/[\s,]+/).filter(Boolean));
            if (r.ok) {
              setDomains(r.data.domains);
              setText(r.data.domains.join("\n"));
              setSaved(`Saved ${r.data.domains.length} domain(s). They apply to the next scan.`);
            } else setSaved("Could not save the list.");
          }}
        >
          Save trusted domains
        </button>
        {saved && <span role="status" className="text-sm text-slate-400">{saved}</span>}
      </div>
    </section>
  );
}

function failureText(r: { ok: false } & ApiFailure): string {
  if (r.kind === "backend_unavailable") return "Cannot reach the PhishGuard API.";
  return ("error" in r && r.error?.message) || "Something went wrong.";
}

function Alert({ children, tone = "error" }: { children: React.ReactNode; tone?: "error" | "warn" | "ok" }) {
  const cls =
    tone === "error"
      ? "border-red-500/50 bg-red-950/30 text-red-200"
      : tone === "warn"
        ? "border-amber-500/50 bg-amber-950/30 text-amber-200"
        : "border-emerald-600/50 bg-emerald-950/30 text-emerald-200";
  return (
    <div role={tone === "error" ? "alert" : "status"} className={`rounded-md border px-3 py-2 text-sm ${cls}`}>
      {children}
    </div>
  );
}

function ConnectForm({ onDone, outlookAvailable }: { onDone: (s: MailboxStatus, note: string) => void; outlookAvailable: boolean }) {
  const id = useId();
  const [provider, setProvider] = useState<(typeof PROVIDERS)[number]["id"]>("gmail");
  const [host, setHost] = useState("imap.gmail.com");
  const [port, setPort] = useState(993);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [folder, setFolder] = useState("INBOX");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const p = PROVIDERS.find((x) => x.id === provider)!;
  const outlook = provider === "outlook";

  async function submit(ev: React.FormEvent) {
    ev.preventDefault();
    setBusy(true);
    setError(null);
    if (outlook) {
      try {
        const r = await api.outlookSignIn(username.trim());
        if (r.ok) {
          sessionStorage.setItem(OUTLOOK_STATE, r.data.state);
          window.location.assign(r.data.authorize_url);
          return;
        }
        setError(failureText(r));
      } catch {
        setError("Could not start Microsoft sign-in. Try again.");
      }
      setBusy(false);
      return;
    }
    const r = await api.mailboxConfigure({ host, port, username, password, folder });
    setBusy(false);
    setPassword("");
    if (r.ok) {
      onDone(
        r.data.status,
        `Connected. ${r.data.messages.toLocaleString()} messages in ${folder}. ` +
          (r.data.password_storage === "keyring"
            ? "The app password is stored in your system's credential manager."
            : "No system credential store was found, so the app password is kept in memory until the API stops."),
      );
    } else setError(failureText(r));
  }

  const field = "w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm";
  return (
    <form onSubmit={submit} className="space-y-3" autoComplete="off">
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1.5">
          <label htmlFor={`${id}-prov`} className="block text-sm font-medium">Provider</label>
          <select
            id={`${id}-prov`}
            value={provider}
            onChange={(e) => {
              const next = PROVIDERS.find((x) => x.id === e.target.value)!;
              setProvider(next.id);
              setHost(next.host);
              setPassword("");
              setError(null);
            }}
            className={field}
          >
            {PROVIDERS.map((x) => (
              <option key={x.id} value={x.id}>{x.label}</option>
            ))}
          </select>
        </div>
        <div className="space-y-1.5">
          <label htmlFor={`${id}-user`} className="block text-sm font-medium">Email address</label>
          <input id={`${id}-user`} type="email" required value={username} onChange={(e) => setUsername(e.target.value)} className={field} />
        </div>
        {!outlook && <div className="space-y-1.5">
          <label htmlFor={`${id}-pw`} className="block text-sm font-medium">App password</label>
          <input
            id={`${id}-pw`}
            type="password"
            required
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={field}
          />
        </div>}
      </div>
      <p className="text-sm text-slate-400">
        {outlook && !outlookAvailable ? "Outlook needs a one-time Microsoft Entra setup. See the Outlook setup guide in the project README." : p.help}
        {provider === "gmail" && <> Then <a className="underline underline-offset-2" href="https://myaccount.google.com/apppasswords" target="_blank" rel="noreferrer">create a Google app password</a> and paste it above.</>}
      </p>
      {!outlook && <details className="inbox-options" open={provider === "other" ? true : undefined}>
        <summary>Server settings</summary>
        <div className="grid gap-3 sm:grid-cols-2">
        <div className="grid grid-cols-[1fr_6rem] gap-2">
          <div className="space-y-1.5">
            <label htmlFor={`${id}-host`} className="block text-sm font-medium">IMAP server</label>
            <input id={`${id}-host`} required value={host} onChange={(e) => setHost(e.target.value)} className={field} />
          </div>
          <div className="space-y-1.5">
            <label htmlFor={`${id}-port`} className="block text-sm font-medium">Port</label>
            <input id={`${id}-port`} type="number" min={1} max={65535} required value={port} onChange={(e) => setPort(Number(e.target.value))} className={field} />
          </div>
        </div>
          <div className="space-y-1.5">
            <label htmlFor={`${id}-folder`} className="block text-sm font-medium">Folder</label>
            <input id={`${id}-folder`} required value={folder} onChange={(e) => setFolder(e.target.value)} className={field} />
          </div>
        </div>
      </details>}
      <button
        type="submit"
        disabled={busy || (outlook && !outlookAvailable)}
        className="rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50"
      >
        {outlook ? (busy ? "Opening Microsoft…" : "Sign in with Outlook") : (busy ? "Testing the sign-in…" : "Connect mailbox")}
      </button>
      {error && <Alert>{error}</Alert>}
    </form>
  );
}

export function Mailbox({ models, loadingModels, alerts, reviewed, onAlerts, onReview, onDismissAlert, inline, activeAlert }: {
  models: ModelInfo[];
  loadingModels: boolean;
  alerts: MailboxAlert[];
  reviewed: ReadonlySet<string>;
  onAlerts: (alerts: MailboxAlert[]) => void;
  onReview: (alert: MailboxAlert) => void;
  onDismissAlert: () => void;
  inline: boolean;
  activeAlert?: string;
}) {
  const id = useId();
  const [status, setStatus] = useState<MailboxStatus | null>(null);
  const [down, setDown] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [completingOutlook, setCompletingOutlook] = useState(false);
  const [modelOverride, setModelOverride] = useState("");
  const model = models.some((item) => item.configuration_id === modelOverride && item.available) ? modelOverride : defaultInboxModel(models);
  const [limit, setLimit] = useState("");
  const [interval, setIntervalS] = useState(300);
  const [pendingAction, setPendingAction] = useState(false);
  const [alertPages, setAlertPages] = useState(1);
  const [alertFilter, setAlertFilter] = useState<AlertFilter>("All");
  const { labels, loaded: labelsLoaded, error: labelsError } = useLinkLabels();
  const [perm, setPerm] = useState<NotificationPermission | "unsupported">("default");
  const lastAlert = useRef<number | null>(null);
  const settingsDialog = useRef<HTMLDialogElement>(null);
  const showMore = useRef<HTMLButtonElement>(null);
  const showLess = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setPerm(typeof Notification === "undefined" ? "unsupported" : Notification.permission);
  }, []);

  const refresh = useCallback(async () => {
    const r = await api.mailbox();
    if (!r.ok) {
      setDown(r.kind === "backend_unavailable");
      return;
    }
    setDown(false);
    setStatus(r.data);
  }, []);

  useEffect(() => {
    const url = new URL(window.location.href);
    const returnedState = url.searchParams.get("state");
    const code = url.searchParams.get("code");
    if (!returnedState && !code && !url.searchParams.has("error")) return;
    for (const key of ["state", "code", "error", "error_description", "error_uri", "session_state"]) url.searchParams.delete(key);
    if (inline) url.hash = "mailbox";
    window.history.replaceState(window.history.state, "", url);
    if (inline) document.getElementById("mailbox")?.scrollIntoView();
    const expectedState = sessionStorage.getItem(OUTLOOK_STATE);
    sessionStorage.removeItem(OUTLOOK_STATE);

    async function finish() {
      if (!expectedState || returnedState !== expectedState) {
        setError("This Outlook sign-in could not be verified. Start again from the Inbox.");
        return;
      }
      if (!code) {
        setError("Microsoft sign-in did not finish. You can try again.");
        return;
      }
      setCompletingOutlook(true);
      try {
        const r = await api.outlookComplete(expectedState, code);
        if (r.ok) {
          setStatus(r.data.status);
          setNote(`Outlook connected. ${r.data.messages.toLocaleString()} messages in your Inbox.`);
          await refresh();
        } else setError(failureText(r));
      } catch {
        setError("Could not complete Outlook sign-in. Try again.");
      } finally {
        setCompletingOutlook(false);
      }
    }
    // Read the OAuth response once when the browser returns from Microsoft.
    void finish();
  }, [refresh, inline]);

  const pollAlerts = useCallback(async () => {
    const r = await api.mailboxAlerts(0);
    if (!r.ok) return;
    const list = r.data.alerts;
    const maxId = list.reduce((m, a) => Math.max(m, a.id), 0);
    if (lastAlert.current !== null && typeof Notification !== "undefined" && Notification.permission === "granted") {
      for (const a of list.filter((x) => x.id > (lastAlert.current ?? 0) && x.source === "monitor")) {
        const notification = new Notification(`Suspicious link in: ${a.subject || "(no subject)"}`, {
          body: `${a.sender ?? "unknown sender"} · ${a.links_flagged} flagged link(s). Don't click links in this email.`,
          tag: `phishguard-${a.id}`,
        });
        notification.onclick = () => { window.focus(); onReview(a); notification.close(); };
      }
    }
    lastAlert.current = maxId;
    onAlerts(list.slice().reverse());
  }, [onAlerts, onReview]);

  const running = status?.job?.status === "running";
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void refresh();
    void pollAlerts();
    const t = setInterval(
      () => {
        void refresh();
        void pollAlerts();
      },
      running ? 1500 : 15000,
    );
    return () => clearInterval(t);
  }, [refresh, pollAlerts, running]);

  async function act(action: () => Promise<{ ok: true } | ({ ok: false } & ApiFailure)>) {
    if (pendingAction) return false;
    setPendingAction(true);
    setError(null);
    try {
      const result = await action();
      if (!result.ok) setError(failureText(result));
      await refresh();
      await pollAlerts();
      return result.ok;
    } catch {
      setError("The mailbox action did not finish. Try again.");
      return false;
    } finally {
      setPendingAction(false);
    }
  }

  if (down) return <p role="status" className="text-sm text-slate-400">The mailbox service is offline. Start PhishGuard’s backend and try again.</p>;
  if (!status) return <p role="status" className="text-sm text-slate-400">Loading mailbox…</p>;

  const job = status.job;
  const monitor = status.monitor;
  const waiting = pendingAction || !model || !status.password_stored;
  const field = "w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm";
  const secondary = "guard-text-button";
  const primary = "ink-button guard-action";
  const newCount = alerts.filter((alert) => !reviewed.has(alertKey(alert))).length;
  const needsReview = (alert: MailboxAlert) => !!alert.flagged_links?.some(({ url }) => !labels[url]);
  const reviewCount = alerts.filter(needsReview).length;
  const alertCounts = { All: alerts.length, New: newCount, Review: labelsLoaded ? reviewCount : null, Reviewed: alerts.length - newCount };
  const filteredAlerts = !inline || alertFilter === "All" ? alerts : alerts.filter((alert) => {
    const key = alertKey(alert);
    if (alertFilter === "Reviewed") return reviewed.has(key);
    // Keep the dialog's opener in the list so it can regain focus on close.
    if (alertFilter === "Review") return (labelsLoaded && needsReview(alert)) || key === activeAlert;
    return !reviewed.has(key) || key === activeAlert;
  });
  const activeIndex = filteredAlerts.findIndex((alert) => alertKey(alert) === activeAlert);
  const lastPage = Math.max(1, Math.ceil(filteredAlerts.length / ALERT_PAGE_SIZE));
  const shownPages = Math.min(lastPage, Math.max(alertPages, Math.ceil((activeIndex + 1) / ALERT_PAGE_SIZE)));
  const shownAlerts = inline ? filteredAlerts.slice(0, shownPages * ALERT_PAGE_SIZE) : filteredAlerts;

  function changeAlertPages(pages: number) {
    setAlertPages(pages);
    if (activeIndex >= pages * ALERT_PAGE_SIZE) onDismissAlert();
    if (pages === 1) requestAnimationFrame(() => showMore.current?.focus());
    else if (pages === lastPage) requestAnimationFrame(() => showLess.current?.focus());
  }

  const settingsFields = (
      <div className="mailbox-settings-fields grid gap-3">
        <label className="grid gap-1 text-sm">How often to check new mail
          <select value={interval} onChange={(e) => setIntervalS(Number(e.target.value))} className={field} disabled={monitor.running}>
            {INTERVALS.map((x) => <option key={x.s} value={x.s}>{x.label}</option>)}
          </select>
        </label>
        <label className="grid gap-1 text-sm">How many recent emails to check now
          <input type="number" min={1} value={limit} onChange={(e) => setLimit(e.target.value)} className={field} placeholder="All emails" />
        </label>
        <label className="grid gap-1 text-sm">Detection model
          <select value={model} onChange={(e) => setModelOverride(e.target.value)} className={field}>
            {groupModels(models).map((g) => (
              <optgroup key={g.label} label={g.label}>
                {g.models.map((m) => <option key={m.configuration_id} value={m.configuration_id} disabled={!m.available}>{m.label}</option>)}
              </optgroup>
            ))}
          </select>
        </label>
        {perm === "default" && (
          <button className={secondary} type="button" onClick={() => Notification.requestPermission().then(setPerm)}>Turn on desktop notifications</button>
        )}
        {perm === "granted" && <p className="text-xs text-slate-400">Desktop alerts are on while PhishGuard is open.</p>}
      </div>
  );
  const disconnect = (
    <button className={`${secondary} text-red-200`} type="button" disabled={pendingAction} onClick={() => act(api.mailboxForget).then((ok) => {
      if (ok) {
        settingsDialog.current?.close();
        setNote("Mailbox disconnected.");
      }
    })}>Disconnect mailbox</button>
  );

  return (
    <div className={inline ? "mailbox-workspace" : "space-y-4"}>
      {note && <Alert tone="ok">{note}</Alert>}
      {error && <Alert>{error}</Alert>}

      {completingOutlook ? <p role="status">Connecting to Outlook…</p> : !status.configured ? (
        <div className={inline ? "mailbox-connect" : "space-y-3"}>
          {inline && <h3>Connect your email</h3>}
          <p className="text-sm text-slate-400">Choose your email provider and sign in. The Guard can check links without opening them or changing your mail.</p>
          <ConnectForm outlookAvailable={status.outlook_available ?? false} onDone={(s, n) => { setStatus(s); setNote(n); }} />
        </div>
      ) : (
        <>
          <div className={inline ? "mailbox-account" : undefined}>
            <div className={inline ? "mailbox-identity" : undefined}>
              {inline && <h3>Connected account</h3>}
              <p className="text-sm text-slate-400 break-words">
                {!inline && "Connected as "}<strong className="text-slate-100">{status.username}</strong>
              </p>
            </div>
            {inline && (
              <>
                <button className="mailbox-settings-trigger" type="button" aria-haspopup="dialog" aria-controls={`${id}-settings`}
                  onClick={() => settingsDialog.current?.showModal()}>Mailbox settings</button>
                <dialog ref={settingsDialog} id={`${id}-settings`} className="guard-alert-dialog mailbox-settings-dialog"
                  aria-labelledby={`${id}-settings-title`}
                  onClick={(event) => { if (event.currentTarget === event.target) event.currentTarget.close(); }}>
                  <div className="guard-dialog-inner">
                    <header className="guard-dialog-heading mb-4">
                      <h2 id={`${id}-settings-title`}>Mailbox settings</h2>
                      <form method="dialog"><button className={secondary}>Close</button></form>
                    </header>
                    {settingsFields}
                    <footer className="mailbox-settings-account">
                      <p className="text-sm text-slate-400 break-words">
                        <span className="block text-xs">Connected account</span>
                        <strong className="text-slate-100">{status.username}</strong>
                      </p>
                      {disconnect}
                    </footer>
                  </div>
                </dialog>
              </>
            )}
          </div>
          {!status.password_stored && <Alert tone="warn">Your sign-in is missing. Disconnect under Settings, then sign in again.</Alert>}
          {!model && <p className="text-sm text-slate-400" role="status">{loadingModels ? "Getting the email checker ready…" : "There are no models available to check your email yet."}</p>}

          <div className={inline ? "mailbox-checks" : "space-y-4"}>
            <section className="guard-task" aria-labelledby={`${id}-auto`}>
              <h3 id={`${id}-auto`}>Automatic checks</h3>
              <p className="text-sm text-slate-400" role="status">
                {monitor.running
                  ? `On · ${monitor.checked ?? 0} new emails checked${monitor.last_check_utc ? ` · Last check at ${new Date(monitor.last_check_utc).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}` : ""}`
                  : `${inline ? "Off · " : ""}Check incoming mail ${INTERVALS.find((option) => option.s === interval)?.label} and get an alert when a link looks suspicious.`}
              </p>
              <div className="mailbox-check-actions">
                {monitor.running
                  ? <button className={secondary} type="button" disabled={pendingAction} onClick={() => act(api.mailboxMonitorStop)}>Turn off automatic checks</button>
                  : <button className={primary} type="button" disabled={waiting} onClick={() => act(() => api.mailboxMonitorStart(model, interval))}>Turn on automatic checks</button>}
              </div>
              <div className="mailbox-check-status space-y-2">
                {monitor.running && <p className="text-xs text-slate-400">{inline ? "Checks continue while PhishGuard’s backend is running." : "You can close this panel while checks run."}</p>}
                {monitor.last_error && <Alert tone="warn">{monitor.last_error}</Alert>}
              </div>
            </section>

            <section className="guard-task" aria-labelledby={`${id}-scan`}>
              <h3 id={`${id}-scan`}>Check emails already in your inbox</h3>
              <p className="text-sm text-slate-400">Look through existing emails for suspicious links.</p>
              <div className="mailbox-check-actions">
                {running
                  ? <button className={secondary} type="button" disabled={pendingAction || job?.cancel_requested} onClick={() => act(api.mailboxScanCancel)}>
                    {job?.cancel_requested ? "Stopping…" : "Cancel check"}</button>
                  : <>
                    <button className={primary} type="button" disabled={waiting} onClick={() => act(() => api.mailboxScan(model, Number(limit) || undefined))}>Check inbox now</button>
                    {job && (job.status === "failed" || job.status === "cancelled") && job.last_uid != null && job.configuration_id === model &&
                      <button className={secondary} type="button" disabled={waiting} onClick={() => act(() => api.mailboxScan(model, undefined, true))}>Resume check</button>}
                  </>}
              </div>
              {job && (
                <div className="mailbox-check-status w-full space-y-2">
                  {running && <progress className="w-full" aria-label="Emails checked" value={job.done} max={Math.max(1, job.total)} />}
                  <p className="text-sm text-slate-400" role="status">
                    {job.status === "complete" ? "Done" : job.status === "running" ? (job.cancel_requested ? "Stopping" : "Checking") : job.status === "cancelled" ? "Cancelled" : "Check stopped"}
                    {" · "}{job.done.toLocaleString()} of {job.total.toLocaleString()} emails checked
                    {" · "}{(job.links_total ?? 0).toLocaleString()} {job.links_total === 1 ? "link" : "links"} in total
                    {" · "}{job.flagged.toLocaleString()} suspicious {job.flagged === 1 ? "email" : "emails"}
                    {" "}({(job.links_flagged ?? 0).toLocaleString()} suspicious {job.links_flagged === 1 ? "link" : "links"})
                  </p>
                  {job.error && <Alert>{job.error}</Alert>}
                </div>
              )}
            </section>
          </div>

          <section className={inline ? "guard-task mailbox-alerts" : "guard-task"} aria-labelledby={`${id}-alerts`}>
            <div className="flex items-center justify-between gap-2">
              <h3 id={`${id}-alerts`}>Suspicious email alerts</h3>
              {!!alerts.length && <button className={secondary} type="button" disabled={pendingAction} onClick={() => act(api.mailboxAlertsClear).then((ok) => {
                if (ok) { setAlertPages(1); onDismissAlert(); }
              })}>Clear alerts</button>}
            </div>
            {inline && (
              <div className="mailbox-alert-filters" role="group" aria-label="Filter suspicious email alerts">
                {ALERT_FILTERS.map((filter) => (
                  <button key={filter} type="button" aria-pressed={alertFilter === filter} onClick={() => {
                    if (alertFilter === filter) return;
                    setAlertFilter(filter);
                    setAlertPages(1);
                    onDismissAlert();
                  }}>
                    {filter} {alertCounts[filter] != null && <span>{alertCounts[filter]}</span>}
                  </button>
                ))}
              </div>
            )}
            {inline && alertFilter === "Review" && (
              <p className="text-sm text-slate-400">Mark each suspicious link Safe or Phishing to clear its alert from this list.</p>
            )}
            {filteredAlerts.length === 0 ? (
              <p className="text-sm text-slate-400">
                {alertFilter === "New" ? "No new alerts." : alertFilter === "Reviewed" ? "No reviewed alerts yet."
                  : alertFilter === "Review" ? (labelsError ?? (labelsLoaded ? "No alerts need review." : "Loading saved labels…"))
                  : inline && !job && !monitor.running ? "Alerts will appear here after you check your inbox or turn on automatic checks."
                  : "No suspicious links found yet."}
              </p>
            ) : (
              <ul className="guard-alerts">
                {shownAlerts.map((a) => {
                  const key = alertKey(a);
                  return (
                    <li key={a.id}>
                      <button type="button" className="guard-alert-row" data-mailbox-alert={a.id} onClick={() => onReview(a)}
                        aria-haspopup="dialog">
                        <span>
                          <strong className="block break-words">{a.subject || "Email without a subject"}</strong>
                          <span className="block text-xs text-slate-400">{a.links_flagged} suspicious {a.links_flagged === 1 ? "link" : "links"} · {new Date(a.created_at_utc).toLocaleString()}</span>
                        </span>
                        {reviewed.has(key)
                          ? <span className="text-xs">Review</span> : <span className="guard-new">New · Review</span>}
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
            {inline && lastPage > 1 && (
              <div className="flex flex-wrap gap-4">
                {shownPages < lastPage && <button ref={showMore} className={secondary} type="button" onClick={() => changeAlertPages(shownPages + 1)}>Show more alerts</button>}
                {shownPages < lastPage && <button className={secondary} type="button" onClick={() => changeAlertPages(lastPage)}>Show all {filteredAlerts.length.toLocaleString()} alerts</button>}
                {shownPages > 1 && <button ref={showLess} className={secondary} type="button" onClick={() => changeAlertPages(shownPages - 1)}>Show less</button>}
              </div>
            )}
          </section>

          {!inline && <details className="inbox-options guard-settings"><summary>Settings</summary>{settingsFields}{disconnect}</details>}
        </>
      )}
    </div>
  );
}

export function alertKey(alert: MailboxAlert) {
  return `${alert.created_at_utc}:${alert.id}`;
}
