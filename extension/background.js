// Polls the local PhishGuard API for email the mailbox monitor has just scored
// and shows a desktop notification with the PhishGuard helmet for each one.
import { apiBase, getSettings } from "./settings.js";

const ALARM = "phishguard-poll";
const MAX_SINGLE = 3; // more new emails than this in one check: one summary notification for the safe ones

async function schedule() {
  const { intervalSeconds } = await getSettings();
  await chrome.alarms.clear(ALARM);
  chrome.alarms.create(ALARM, { delayInMinutes: 0.1, periodInMinutes: Math.max(30, intervalSeconds) / 60 });
}

chrome.runtime.onInstalled.addListener(() => { schedule(); poll(); });
chrome.runtime.onStartup.addListener(() => { schedule(); poll(); });
chrome.alarms.onAlarm.addListener((alarm) => { if (alarm.name === ALARM) poll(); });
chrome.storage.onChanged.addListener(async (changes, area) => {
  if (area === "sync" && (changes.intervalSeconds || changes.apiUrl)) {
    // A different server: start watching from now instead of replaying its history.
    if (changes.apiUrl) await chrome.storage.local.remove(["instance", "lastSeq", "history", "unseen"]);
    await schedule();
    await poll();
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  if (msg?.type === "poll") poll().then(reply);
  if (msg?.type === "test") testNotification().then(reply);
  if (msg?.type === "seen") markSeen().then(reply);
  return true;
});

chrome.notifications.onClicked.addListener(async (id) => {
  chrome.notifications.clear(id);
  await markSeen();
  await openApp();
});

async function openApp() {
  const { appUrl } = await getSettings();
  const pattern = appUrl.replace(/\/+$/, "") + "/*";
  try {
    const [tab] = await chrome.tabs.query({ url: pattern });
    if (tab) {
      await chrome.tabs.update(tab.id, { active: true });
      await chrome.windows.update(tab.windowId, { focused: true });
      return;
    }
  } catch { /* no permission to read that origin's tabs: just open a new one */ }
  await chrome.tabs.create({ url: appUrl });
}

async function getJson(url) {
  const r = await fetch(url, { cache: "no-store" });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

// One check. Returns a status object that the popup shows.
async function poll() {
  const settings = await getSettings();
  const base = apiBase(settings);
  const now = new Date().toISOString();
  try {
    const [status, local] = await Promise.all([
      getJson(`${base}/api/v1/mailbox`),
      chrome.storage.local.get(["instance", "lastSeq", "unseen", "history"]),
    ]);
    const sameRun = local.instance && local.lastSeq !== undefined;
    let recent = await getJson(`${base}/api/v1/mailbox/recent?after_seq=${sameRun ? local.lastSeq : 0}`);
    let emails = recent.emails;
    if (!sameRun) {
      // First check ever (or after changing the API address): start from now, don't replay old mail.
      emails = [];
    } else if (recent.instance !== local.instance) {
      // The API restarted, so seq numbers started over: everything it lists now is new.
      recent = await getJson(`${base}/api/v1/mailbox/recent?after_seq=0`);
      emails = recent.emails;
    }
    let unseen = local.unseen || 0;
    unseen += await notify(emails, settings);
    const result = {
      ok: true, checkedAt: now, monitor: status.monitor, configured: status.configured,
      username: status.username,
    };
    const history = [...(local.history || []), ...emails].slice(-20);
    await chrome.storage.local.set({ instance: recent.instance, lastSeq: recent.latest_seq, unseen, history, last: result });
    await setBadge(unseen, result);
    return result;
  } catch (err) {
    const result = { ok: false, checkedAt: now, error: `Cannot reach PhishGuard at ${base} (${err.message}).` };
    await chrome.storage.local.set({ last: result });
    await setBadge(0, result);
    return result;
  }
}

function describe(email) {
  const subject = email.subject || "(no subject)";
  const from = email.sender || "unknown sender";
  switch (email.verdict) {
    case "flagged": {
      const score = email.max_score != null ? ` · risk ${(email.max_score * 100).toFixed(0)}%` : "";
      const links = email.links_flagged === 1 ? "1 suspicious link" : `${email.links_flagged} suspicious links`;
      return { title: "⚠ Suspicious email – be careful", message: subject, context: `${from} · ${links}${score}` };
    }
    case "not_flagged":
      return { title: "New email – links look safe", message: subject, context: from };
    case "no_links":
      return { title: "New email – no links to check", message: subject, context: from };
    default:
      return { title: "New email – could not be checked", message: subject, context: from };
  }
}

async function show(id, { title, message, context }, flagged) {
  await chrome.notifications.create(id, {
    type: "basic",
    iconUrl: flagged ? "icons/alert-128.png" : "icons/icon-128.png",
    title,
    message,
    contextMessage: context,
    priority: flagged ? 2 : 0,
    requireInteraction: flagged, // a suspicious email stays on screen until dismissed
  });
}

// Returns the number of flagged emails notified.
async function notify(emails, settings) {
  const flagged = emails.filter((e) => e.verdict === "flagged");
  const others = settings.notifyAll ? emails.filter((e) => e.verdict !== "flagged") : [];
  for (const e of flagged) await show(`pg-${e.seq}`, describe(e), true);
  if (others.length > MAX_SINGLE) {
    await show(`pg-batch-${others.at(-1).seq}`, {
      title: `${others.length} new emails checked`,
      message: flagged.length ? "The others look safe." : "None of them look suspicious.",
      context: "PhishGuard",
    }, false);
  } else {
    for (const e of others) await show(`pg-${e.seq}`, describe(e), false);
  }
  return flagged.length;
}

async function setBadge(unseen, result) {
  if (!result.ok) {
    await chrome.action.setBadgeBackgroundColor({ color: "#6b6b6b" });
    await chrome.action.setBadgeText({ text: "!" });
    await chrome.action.setTitle({ title: "PhishGuard: not connected" });
    return;
  }
  await chrome.action.setBadgeBackgroundColor({ color: "#b3261e" });
  await chrome.action.setBadgeText({ text: unseen ? (unseen > 99 ? "99+" : String(unseen)) : "" });
  const watching = result.monitor?.running ? "watching your inbox" : "automatic checks are off";
  await chrome.action.setTitle({ title: `PhishGuard: ${watching}${unseen ? `, ${unseen} suspicious` : ""}` });
}

async function markSeen() {
  const { last } = await chrome.storage.local.get("last");
  await chrome.storage.local.set({ unseen: 0 });
  if (last) await setBadge(0, last);
}

async function testNotification() {
  await show(`pg-test-${Date.now()}`, describe({
    verdict: "flagged", subject: "Your account will be suspended – confirm now",
    sender: "PhishGuard test <test@example.invalid>", links_flagged: 1, max_score: 0.97,
  }), true);
  return { ok: true };
}
