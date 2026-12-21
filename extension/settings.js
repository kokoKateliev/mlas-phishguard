// Shared by the background worker, the popup and the options page.

export const DEFAULTS = {
  apiUrl: "http://127.0.0.1:18742",   // the PhishGuard backend (make api)
  appUrl: "http://localhost:3000",   // the PhishGuard web app, opened when a notification is clicked
  intervalSeconds: 30,               // Chrome runs alarms at most every 30 seconds
  notifyAll: true,                   // false: only suspicious (flagged) email
};

export async function getSettings() {
  const stored = await chrome.storage.sync.get(DEFAULTS);
  return { ...DEFAULTS, ...stored };
}

export function apiBase(settings) {
  return settings.apiUrl.replace(/\/+$/, "");
}

export function originPattern(url) {
  const u = new URL(url);
  return `${u.protocol}//${u.hostname}/*`;
}
