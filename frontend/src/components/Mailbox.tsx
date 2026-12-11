"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";
import {
  api,
  groupModels,
  type ApiFailure,
  type MailboxAlert,
  type MailboxEmail,
  type MailboxStatus,
  type ModelInfo,
} from "@/api/client";
import { MarkAllSafe } from "@/components/Labels";
import { LinkReview } from "@/components/LinkReview";

const PROVIDERS = [
  { id: "gmail", label: "Gmail", host: "imap.gmail.com", help: "Turn on 2-Step Verification, then create an app password at myaccount.google.com/apppasswords." },
  { id: "yahoo", label: "Yahoo Mail", host: "imap.mail.yahoo.com", help: "Create an app password under Account security › Generate app password." },
  { id: "icloud", label: "iCloud Mail", host: "imap.mail.me.com", help: "Create an app-specific password at account.apple.com." },
  { id: "other", label: "Other (IMAP over TLS)", host: "", help: "Use your provider's IMAP server and an app password if it offers one." },
] as const;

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

function FlaggedEmail({ e, extra }: { e: MailboxEmail; extra?: string }) {
  return (
    <li className="space-y-1 py-2 text-sm">
      <p className="font-medium">{e.subject || "(no subject)"}</p>
      <p className="text-xs text-slate-400">
        {e.sender ?? "unknown sender"}
        {e.date ? ` · ${e.date}` : ""}
        {extra ? ` · ${extra}` : ""} · {e.links_flagged} of {e.links_scored} links flagged
        {e.max_score != null && `, highest ${e.max_score.toFixed(3)}`}
      </p>
      {!!e.flagged_links?.length && (
        <details className="mt-2">
          <summary className="font-medium">Review flagged links</summary>
          <ul className="my-2">
            {e.flagged_links.map((link, index) => (
              <LinkReview key={`${link.url}-${index}`} link={link} verdict="Phishing flagged" flagged />
            ))}
          </ul>
          <MarkAllSafe urls={e.flagged_links.map((link) => link.url)} />
        </details>
      )}
    </li>
  );
}

function ConnectForm({ onDone }: { onDone: (s: MailboxStatus, note: string) => void }) {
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

  async function submit(ev: React.FormEvent) {
    ev.preventDefault();
    setBusy(true);
    setError(null);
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
        <div className="space-y-1.5">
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
        </div>
      </div>
      <p className="text-sm text-slate-400">{p.help}</p>
      <details className="inbox-options" open={provider === "other" ? true : undefined}>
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
      </details>
      <p className="text-sm text-slate-400">For Outlook, upload an exported .eml file below.</p>
      <button
        type="submit"
        disabled={busy}
        className="rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50"
      >
        {busy ? "Testing the sign-in…" : "Connect mailbox"}
      </button>
      {error && <Alert>{error}</Alert>}
    </form>
  );
}

export function Mailbox({ models }: { models: ModelInfo[] }) {
  const id = useId();
  const [status, setStatus] = useState<MailboxStatus | null>(null);
  const [down, setDown] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [model, setModel] = useState("");
  const [limit, setLimit] = useState("");
  const [interval, setIntervalS] = useState(300);
  const [alerts, setAlerts] = useState<MailboxAlert[]>([]);
  const [perm, setPerm] = useState<NotificationPermission | "unsupported">("default");
  const lastAlert = useRef<number | null>(null);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setPerm(typeof Notification === "undefined" ? "unsupported" : Notification.permission);
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setModel((cur) => cur || defaultInboxModel(models));
  }, [models]);

  const refresh = useCallback(async () => {
    const r = await api.mailbox();
    if (!r.ok) {
      setDown(r.kind === "backend_unavailable");
      return;
    }
    setDown(false);
    setStatus(r.data);
  }, []);

  const pollAlerts = useCallback(async () => {
    const r = await api.mailboxAlerts(0);
    if (!r.ok) return;
    const list = r.data.alerts;
    const maxId = list.reduce((m, a) => Math.max(m, a.id), 0);
    if (lastAlert.current !== null && typeof Notification !== "undefined" && Notification.permission === "granted") {
      for (const a of list.filter((x) => x.id > (lastAlert.current ?? 0) && x.source === "monitor")) {
        new Notification(`Phishing link in: ${a.subject || "(no subject)"}`, {
          body: `${a.sender ?? "unknown sender"} · ${a.links_flagged} flagged link(s). Don't click links in this email.`,
          tag: `phishguard-${a.id}`,
        });
      }
    }
    lastAlert.current = maxId;
    setAlerts(list.slice().reverse());
  }, []);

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

  async function act(p: Promise<{ ok: true } | ({ ok: false } & ApiFailure)>) {
    setError(null);
    const r = await p;
    if (!r.ok) setError(failureText(r));
    await refresh();
    await pollAlerts();
  }

  if (down) return null; // the page above already reports that the API is unreachable
  if (!status) return <p role="status" className="text-sm text-slate-400">Loading mailbox…</p>;

  const field = "rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm";
  const btn = "rounded-md bg-sky-600 px-3 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50";
  const btn2 = "rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800 disabled:opacity-50";
  const job = status.job;
  const mon = status.monitor;

  return (
    <section aria-labelledby={`${id}-h`} className="space-y-4 rounded-xl border border-slate-800 p-4">
      <h2 id={`${id}-h`} className="text-lg font-semibold">
        {status.configured ? "Connected mailbox" : "Mailbox sign-in"}
      </h2>
      {note && <Alert tone="ok">{note}</Alert>}
      {error && <Alert>{error}</Alert>}

      {!status.configured ? (
        <ConnectForm
          onDone={(s, n) => {
            setStatus(s);
            setNote(n);
          }}
        />
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
            <p>
              <span className="text-slate-400">Signed in as</span> {status.username} <span className="text-slate-400">on</span> {status.host}
              <span className="text-slate-400">, folder</span> {status.folder} <span className="text-slate-400">(read-only)</span>
            </p>
            <button type="button" className={btn2} onClick={() => act(api.mailboxForget()).then(() => setNote("Mailbox disconnected and the stored password removed."))}>
              Disconnect and forget password
            </button>
          </div>
          {!status.password_stored && (
            <Alert tone="warn">The app password is not stored any more (the API restarted without a credential manager). Disconnect and connect again.</Alert>
          )}
          {status.password_storage === "memory" && status.password_stored && (
            <Alert tone="warn">No system credential manager was found, so the password is kept in memory until the API stops.</Alert>
          )}

          <details className="inbox-options">
            <summary>Scan settings</summary>
            <label htmlFor={`${id}-model`} className="block text-sm font-medium">Model for the mailbox</label>
            <select id={`${id}-model`} value={model} onChange={(e) => setModel(e.target.value)} className={`${field} min-w-72`}>
              {groupModels(models).map((g) => (
                <optgroup key={g.label} label={g.label}>
                  {g.models.map((m) => (
                    <option key={m.configuration_id} value={m.configuration_id} disabled={!m.available}>{m.label}</option>
                  ))}
                </optgroup>
              ))}
            </select>
          </details>

          <div className="grid gap-4">
            {/* full scan */}
            <div className="space-y-3 rounded-lg border border-slate-800 p-3">
              <h3 className="font-medium">Scan all emails</h3>
              <div className="flex flex-wrap items-end gap-2">
                <div className="space-y-1.5">
                  <label htmlFor={`${id}-limit`} className="block text-xs text-slate-400">Most recent (empty = all)</label>
                  <input id={`${id}-limit`} type="number" min={1} value={limit} onChange={(e) => setLimit(e.target.value)} className={`${field} w-32`} placeholder="all" />
                </div>
                {running ? (
                  <button type="button" className={btn2} onClick={() => act(api.mailboxScanCancel())}>Cancel scan</button>
                ) : (
                  <>
                    {job && (job.status === "failed" || job.status === "cancelled") && job.last_uid != null && job.configuration_id === model && (
                      <button type="button" className={btn} disabled={!status.password_stored} onClick={() => act(api.mailboxScan(model, undefined, true))}>
                        Resume scan
                      </button>
                    )}
                    <button type="button" className={btn} disabled={!model || !status.password_stored} onClick={() => act(api.mailboxScan(model, Number(limit) || undefined))}>
                      {job ? "Scan again from the start" : "Scan mailbox"}
                    </button>
                  </>
                )}
              </div>
              {job && (
                <div className="space-y-2">
                  <div className="h-2 overflow-hidden rounded bg-slate-800" role="progressbar" aria-valuemin={0} aria-valuemax={job.total} aria-valuenow={job.done} aria-label="Scan progress">
                    <div className="h-full bg-sky-500" style={{ width: `${job.total ? (100 * job.done) / job.total : 100}%` }} />
                  </div>
                  <p className="text-sm text-slate-300" aria-live="polite">
                    {job.status === "running" ? "Scanning" : job.status === "complete" ? "Finished" : job.status === "cancelled" ? "Cancelled" : "Failed"}: {job.done.toLocaleString()} of{" "}
                    {job.total.toLocaleString()} emails · <strong className="text-red-300">{job.flagged} flagged</strong> · {job.not_flagged} not flagged · {job.no_links} without links
                    {job.unreadable ? ` · ${job.unreadable} unreadable` : ""}
                    {job.reconnects ? ` · reconnected ${job.reconnects} time(s)` : ""}
                    {job.flagged_raw !== job.flagged && ` · the raw model alone would have flagged ${job.flagged_raw}`}
                  </p>
                  {job.error && <Alert>{job.error}</Alert>}
                  {job.results.length > 0 && (
                    <ul className="max-h-96 space-y-2 overflow-y-auto">
                      {job.results.map((e) => (
                        <FlaggedEmail key={e.uid} e={e} />
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>

            {/* monitor */}
            <details className="inbox-options space-y-3" open={mon.running ? true : undefined}>
              <summary>Watch for new emails</summary>
              <div className="flex flex-wrap items-end gap-2">
                <div className="space-y-1.5">
                  <label htmlFor={`${id}-int`} className="block text-xs text-slate-400">Check</label>
                  <select id={`${id}-int`} value={interval} onChange={(e) => setIntervalS(Number(e.target.value))} className={field} disabled={mon.running}>
                    {INTERVALS.map((x) => (
                      <option key={x.s} value={x.s}>{x.label}</option>
                    ))}
                  </select>
                </div>
                {mon.running ? (
                  <button type="button" className={btn2} onClick={() => act(api.mailboxMonitorStop())}>Stop watching</button>
                ) : (
                  <button type="button" className={btn} disabled={!model || !status.password_stored} onClick={() => act(api.mailboxMonitorStart(model, interval))}>
                    Start watching
                  </button>
                )}
              </div>
              <p className="text-sm text-slate-300" aria-live="polite">
                {mon.running
                  ? `Watching with ${mon.model_version}. Last check: ${mon.last_check_utc ? new Date(mon.last_check_utc).toLocaleTimeString() : "starting"}. ${mon.checked ?? 0} new email(s) checked.`
                  : "Not watching. Only emails that arrive after you start are checked."}
              </p>
              {mon.last_error && <Alert tone="warn">{mon.last_error}</Alert>}
              {perm === "unsupported" ? (
                <p className="text-xs text-slate-400">This browser does not support notifications; alerts appear in the list below.</p>
              ) : perm === "granted" ? (
                <p className="text-xs text-slate-400">Desktop notifications are on. They appear while this PhishGuard page is open in a browser tab.</p>
              ) : (
                <button type="button" className={btn2} onClick={() => Notification.requestPermission().then(setPerm)} disabled={perm === "denied"}>
                  {perm === "denied" ? "Notifications are blocked in the browser settings" : "Turn on desktop notifications"}
                </button>
              )}
            </details>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="font-medium">Alerts ({alerts.length})</h3>
              {alerts.length > 0 && (
                <button type="button" className={btn2} onClick={() => act(api.mailboxAlertsClear())}>Clear alerts</button>
              )}
            </div>
            {alerts.length === 0 ? (
              <p className="text-sm text-slate-400">No flagged emails yet.</p>
            ) : (
              <ul className="max-h-[32rem] space-y-2 overflow-y-auto">
                {alerts.map((a) => (
                  <FlaggedEmail key={a.id} e={a} extra={`${a.source === "monitor" ? "new mail" : "mailbox scan"}, ${new Date(a.created_at_utc).toLocaleString()}`} />
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </section>
  );
}
