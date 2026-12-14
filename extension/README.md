# PhishGuard Mail Alerts (Chrome extension)

Shows a desktop notification with the PhishGuard helmet whenever your connected
mailbox receives a new email, and a red, sticky one when PhishGuard flags it as
suspicious. It works while the PhishGuard tab is closed, as long as the backend
is running.

![helmet](icons/icon-48.png) normal email · ![alert](icons/alert-128.png) suspicious email (shown at 128 px)

## How it works

The backend's mailbox monitor (**Inbox → Turn on automatic checks**) reads new
mail from your IMAP server and scores every link. The extension asks the local
API every 30 seconds (configurable) for the emails the monitor has scored since
its last check, using `GET /api/v1/mailbox/recent?after_seq=N`, and notifies you:

| Verdict | Notification |
| --- | --- |
| Suspicious (flagged) | "⚠ Suspicious email – be careful", subject, sender, risk score. Stays on screen until dismissed and adds to the red badge count. |
| Links look safe | "New email – links look safe" (only with *Notify for every new email*) |
| No links / unreadable | "New email – no links to check" / "could not be checked" (same setting) |

More than three non-suspicious emails in one check become one summary
notification. Clicking any notification opens (or focuses) the PhishGuard web
app, where the full alert with its reasons is listed. The toolbar popup shows
whether the backend is reachable, whether automatic checks are on, and the
last few emails.

Nothing leaves your machine: the extension only talks to the API address you
set (by default `http://127.0.0.1:8000`), and the API keeps the list of
recent emails in memory only (last 100, cleared on restart or when you
disconnect the mailbox).

## Install (unpacked)

1. Start the backend (`make api`, see [SETUP.md](../SETUP.md)) and the web app.
2. In the web app, connect your mailbox on the Inbox page and select
   **Turn on automatic checks**.
3. In Chrome, open `chrome://extensions`, switch on **Developer mode**
   (top right), select **Load unpacked** and choose this `extension/` folder.
4. Pin the helmet from the puzzle-piece menu so you can see its badge.
5. Open the extension's **Settings** and select **Show a test notification**.
   If nothing appears, allow notifications for Chrome in your operating
   system (Windows: *Settings → System → Notifications → Google Chrome*;
   macOS: *System Settings → Notifications → Google Chrome*), and check that
   Windows *Do not disturb* / macOS *Focus* is off.

After pulling changes to this folder, select the reload arrow on the
extension's card in `chrome://extensions`.

## Settings

| Setting | Default | |
| --- | --- | --- |
| PhishGuard API address | `http://127.0.0.1:8000` | Another address asks for Chrome's permission to reach it. |
| PhishGuard web app address | `http://localhost:3000` | Opened when you click a notification. |
| Check every (seconds) | 30 | Minimum 30 (Chrome's limit for extension alarms). How often the mail server itself is read is set by the backend monitor's interval. |
| Notify for every new email | on | Off: only suspicious email. |

The first check after installing, or after changing the API address, starts
from "now": mail scored earlier is not replayed. If the backend restarts, the
extension notices and picks up mail scored after the restart.

## Troubleshooting

- **Badge shows "!"**: the API cannot be reached. Check that the backend is
  running and open <http://127.0.0.1:8000/api/v1/health>.
- **Popup says automatic checks are off**: turn them on from the Inbox page.
  They stop when the backend stops, so turn them on again after a restart.
- **No notification for an email**: the monitor only scores mail that arrives
  after automatic checks were turned on, and checks at the interval chosen in
  the app (30 s to 1 h).
