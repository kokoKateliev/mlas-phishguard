import { DEFAULTS, getSettings, originPattern } from "./settings.js";

const $ = (id) => document.getElementById(id);
const LOCAL = new Set(["127.0.0.1", "localhost"]);

const s = await getSettings();
$("apiUrl").value = s.apiUrl;
$("appUrl").value = s.appUrl;
$("intervalSeconds").value = s.intervalSeconds;
$("notifyAll").checked = s.notifyAll;

$("form").onsubmit = async (event) => {
  event.preventDefault();
  const next = {
    apiUrl: $("apiUrl").value.trim() || DEFAULTS.apiUrl,
    appUrl: $("appUrl").value.trim() || DEFAULTS.appUrl,
    intervalSeconds: Math.min(3600, Math.max(30, Number($("intervalSeconds").value) || DEFAULTS.intervalSeconds)),
    notifyAll: $("notifyAll").checked,
  };
  // The extension can reach localhost out of the box; any other server needs the user's permission.
  if (!LOCAL.has(new URL(next.apiUrl).hostname)) {
    const granted = await chrome.permissions.request({ origins: [originPattern(next.apiUrl)] });
    if (!granted) { $("msg").textContent = "Not saved: Chrome needs permission to reach that address."; return; }
  }
  await chrome.storage.sync.set(next);
  const result = await chrome.runtime.sendMessage({ type: "poll" });
  $("msg").textContent = result?.ok ? "Saved. Connected to PhishGuard." : `Saved, but ${result?.error ?? "the API did not answer."}`;
};

$("test").onclick = () => chrome.runtime.sendMessage({ type: "test" });
