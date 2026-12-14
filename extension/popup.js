import { getSettings } from "./settings.js";

const $ = (id) => document.getElementById(id);
const VERDICT = { flagged: "Suspicious", not_flagged: "Looks safe", no_links: "No links", unreadable: "Not checked" };

function render(last, history) {
  const dot = $("dot");
  if (!last) { $("state").textContent = "Not checked yet"; return; }
  if (!last.ok) {
    dot.className = "dot bad";
    $("state").textContent = "Not connected";
    $("detail").textContent = `${last.error} Start the backend (make api) or fix the address in Settings.`;
    return;
  }
  const m = last.monitor || {};
  if (!last.configured) {
    dot.className = "dot warn";
    $("state").textContent = "No mailbox connected";
    $("detail").textContent = "Connect your mailbox in PhishGuard, then select “Turn on automatic checks”.";
  } else if (!m.running) {
    dot.className = "dot warn";
    $("state").textContent = "Automatic checks are off";
    $("detail").textContent = `Mailbox ${last.username ?? ""} is connected, but new mail is not being watched. On the Inbox page, select “Turn on automatic checks”.`;
  } else {
    dot.className = "dot ok";
    $("state").textContent = `Watching ${last.username ?? "your inbox"}`;
    const lastCheck = m.last_check_utc ? new Date(m.last_check_utc).toLocaleTimeString() : "not yet";
    $("detail").textContent = `Mail server checked every ${m.interval_seconds}s (last ${lastCheck}). ${m.last_error ?? ""}`;
  }
  if (history.length) {
    $("recent").hidden = false;
    $("list").replaceChildren(...history.slice(-6).reverse().map((e) => {
      const li = document.createElement("li");
      li.className = e.verdict;
      const s = document.createElement("span");
      s.className = "subject";
      s.textContent = e.subject || "(no subject)";
      const d = document.createElement("span");
      d.className = "muted";
      d.textContent = `${VERDICT[e.verdict] ?? e.verdict} · ${e.sender || "unknown sender"}`;
      li.append(s, d);
      return li;
    }));
  }
}

async function refresh(pollFirst) {
  const last = pollFirst ? await chrome.runtime.sendMessage({ type: "poll" }) : (await chrome.storage.local.get("last")).last;
  const { history = [] } = await chrome.storage.local.get("history");
  render(last, history);
}

$("open").onclick = async () => {
  const { appUrl } = await getSettings();
  chrome.tabs.create({ url: appUrl });
  window.close();
};
$("check").onclick = () => refresh(true);
$("settings").onclick = () => chrome.runtime.openOptionsPage();

// Opening the popup counts as seeing the suspicious-email count on the badge.
refresh(true).then(() => chrome.runtime.sendMessage({ type: "seen" }));
