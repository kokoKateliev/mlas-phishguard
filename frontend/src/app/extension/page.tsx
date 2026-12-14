import Link from "next/link";

export const metadata = { title: "Chrome extension · PhishGuard" };

const API = "http://127.0.0.1:8000";

export default function ExtensionPage() {
  return (
    <article className="editorial-section guide" aria-labelledby="extension-heading">
      <p className="hero-kicker">PhishGuard Mail Alerts</p>
      <h2 id="extension-heading">Get alerts on your desktop.</h2>
      <p className="section-intro">
        The PhishGuard Chrome extension shows a notification when new email arrives in your connected mailbox, and a red one that stays on
        screen when PhishGuard thinks an email is suspicious. It keeps working while the PhishGuard tab is closed.
      </p>

      <nav className="guide-contents" aria-label="On this page">
        <ol>
          <li><a href="#what-it-does">What it does</a></li>
          <li><a href="#before-you-start">Before you start</a></li>
          <li><a href="#install">Install the extension</a></li>
          <li><a href="#test">Check that notifications appear</a></li>
          <li><a href="#notifications">Notifications</a></li>
          <li><a href="#settings">Settings</a></li>
          <li><a href="#troubleshooting">Troubleshooting</a></li>
        </ol>
      </nav>

      <section id="what-it-does" aria-labelledby="what-heading">
        <h3 id="what-heading">What it does</h3>
        <p>
          On the Inbox page, <strong>Turn on automatic checks</strong> makes the PhishGuard backend read new mail from your mail server and
          score every link. The extension asks the backend every 30 seconds which emails were scored since its last check, and shows a
          notification for each one. Clicking a notification opens PhishGuard, where the full alert and its reasons are listed.
        </p>
        <p>
          Nothing leaves your computer. The extension only talks to the PhishGuard backend address you set (<code>{API}</code> by
          default), and the backend keeps the list of recent emails in memory only: the last 100, cleared when it restarts or when you
          disconnect the mailbox.
        </p>
      </section>

      <section id="before-you-start" aria-labelledby="before-heading">
        <h3 id="before-heading">Before you start</h3>
        <ul>
          <li>Google Chrome on your computer.</li>
          <li>
            A copy of the PhishGuard project on your computer. The extension is the <code>extension</code> folder in it.
          </li>
          <li>
            The PhishGuard backend running, with <code>make api</code>, and the web app running, with <code>make web</code>. The{" "}
            <a href="https://github.com/kokoKateliev/mlas-phishguard/blob/master/SETUP.md">setup guide</a> has the details.
          </li>
          <li>
            Your mailbox connected on the <Link href="/inbox">Inbox page</Link>, with <strong>Turn on automatic checks</strong> selected.
            Automatic checks stop when the backend stops, so turn them on again after every restart.
          </li>
        </ul>
      </section>

      <section id="install" aria-labelledby="install-heading">
        <h3 id="install-heading">Install the extension</h3>
        <ol className="guide-steps">
          <li>
            In Chrome, open <code>chrome://extensions</code>. Type it in the address bar, because a link cannot open it.
          </li>
          <li>Switch on <strong>Developer mode</strong>, at the top right of the page.</li>
          <li>
            Select <strong>Load unpacked</strong> and choose the <code>extension</code> folder inside the PhishGuard project. Choose the folder
            itself, the one that contains <code>manifest.json</code>.
          </li>
          <li>
            <strong>PhishGuard Mail Alerts</strong> appears in the list. Open the puzzle-piece menu next to the address bar and pin it, so its
            helmet and badge stay visible.
          </li>
          <li>
            Select the helmet. The popup should say <strong>Watching</strong> and your email address. If it says something else, see{" "}
            <a href="#troubleshooting">Troubleshooting</a>.
          </li>
        </ol>
        <p className="guide-note">
          After you pull new changes to the <code>extension</code> folder, select the reload arrow on the extension&rsquo;s card in{" "}
          <code>chrome://extensions</code>. Chrome does not pick up changes on its own.
        </p>
      </section>

      <section id="test" aria-labelledby="test-heading">
        <h3 id="test-heading">Check that notifications appear</h3>
        <ol className="guide-steps">
          <li>Select the helmet, then <strong>Settings</strong>.</li>
          <li>
            Select <strong>Show a test notification</strong>. A notification with the PhishGuard helmet should appear in the corner of your
            screen, or in the notification center.
          </li>
          <li>
            If nothing appears, your operating system is probably blocking Chrome&rsquo;s notifications. See{" "}
            <a href="#no-notifications">Notifications do not appear</a>.
          </li>
        </ol>
      </section>

      <section id="notifications" aria-labelledby="notifications-heading">
        <h3 id="notifications-heading">Notifications</h3>
        <div className="guide-table">
          <table>
            <thead>
              <tr><th scope="col">When</th><th scope="col">What you see</th></tr>
            </thead>
            <tbody>
              <tr>
                <td>PhishGuard flags an email as suspicious</td>
                <td>
                  <strong className="guide-danger">⚠ Suspicious email – be careful</strong>, with the subject, the sender and the risk score. It
                  stays on screen until you dismiss it, and adds one to the red count on the helmet.
                </td>
              </tr>
              <tr>
                <td>The links in an email look safe</td>
                <td><strong>New email – links look safe</strong>, with the subject and the sender.</td>
              </tr>
              <tr>
                <td>An email has no links</td>
                <td><strong>New email – no links to check</strong></td>
              </tr>
              <tr>
                <td>An email could not be read</td>
                <td><strong>New email – could not be checked</strong></td>
              </tr>
              <tr>
                <td>More than three new emails in one check</td>
                <td>Suspicious ones still get their own notification. The rest are summed up in one, such as <strong>5 new emails checked</strong>.</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p>
          Only suspicious emails get a notification when <strong>Notify for every new email</strong> is off. Opening the popup or clicking a
          notification clears the red count.
        </p>
        <p>The helmet&rsquo;s badge tells you the state at a glance:</p>
        <dl className="guide-terms">
          <div><dt>No badge</dt><dd>Connected, and nothing suspicious since you last looked.</dd></div>
          <div><dt>Red number</dt><dd>Suspicious emails you have not looked at yet.</dd></div>
          <div><dt>Grey &ldquo;!&rdquo;</dt><dd>The extension cannot reach the PhishGuard backend.</dd></div>
        </dl>
      </section>

      <section id="settings" aria-labelledby="settings-heading">
        <h3 id="settings-heading">Settings</h3>
        <p>Select the helmet, then <strong>Settings</strong>. Select <strong>Save</strong> after a change.</p>
        <div className="guide-table">
          <table>
            <thead>
              <tr><th scope="col">Setting</th><th scope="col">Default</th><th scope="col">What it does</th></tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row">PhishGuard API address</th>
                <td><code>{API}</code></td>
                <td>
                  Where the backend runs. Change it only if you started the backend on another address or port. For an address other than{" "}
                  <code>localhost</code> or <code>127.0.0.1</code>, Chrome asks for permission to reach it.
                </td>
              </tr>
              <tr>
                <th scope="row">PhishGuard web app address</th>
                <td><code>http://localhost:3000</code></td>
                <td>The page that opens when you click a notification.</td>
              </tr>
              <tr>
                <th scope="row">Check every (seconds)</th>
                <td>30</td>
                <td>
                  How often the extension asks the backend for new results. 30 is the lowest Chrome allows. How often the mail server is read is
                  set separately, in the automatic checks on the Inbox page (30 seconds to 1 hour).
                </td>
              </tr>
              <tr>
                <th scope="row">Notify for every new email</th>
                <td>On</td>
                <td>Turn it off to be notified only about suspicious email.</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p>
          The first check after you install the extension, or after you change the API address, starts from that moment: mail scored earlier
          is not shown again. If the backend restarts, the extension notices and picks up the mail scored after the restart.
        </p>
      </section>

      <section id="troubleshooting" aria-labelledby="troubleshooting-heading">
        <h3 id="troubleshooting-heading">Troubleshooting</h3>
        <div className="guide-faq">
          <h4>The helmet shows a grey &ldquo;!&rdquo;, or the popup says &ldquo;Not connected&rdquo;</h4>
          <p>
            The backend is not running, or runs on another address. Start it with <code>make api</code> and open{" "}
            <a href={`${API}/api/v1/health`}>{API}/api/v1/health</a>. If that page loads, check the API address in the extension&rsquo;s
            settings. Then select <strong>Check now</strong> in the popup.
          </p>

          <h4>The popup says &ldquo;Automatic checks are off&rdquo; or &ldquo;No mailbox connected&rdquo;</h4>
          <p>
            Go to the <Link href="/inbox">Inbox page</Link>, connect your mailbox if needed, and select <strong>Turn on automatic checks</strong>.
            This is needed again after every backend restart.
          </p>

          <h4 id="no-notifications">Notifications do not appear, not even the test one</h4>
          <p>Your operating system is hiding Chrome&rsquo;s notifications.</p>
          <ul>
            <li>
              Windows: open <strong>Settings → System → Notifications</strong>, make sure <strong>Notifications</strong> is on, and switch on{" "}
              <strong>Google Chrome</strong> in the list of apps. Turn off <strong>Do not disturb</strong>, and check that{" "}
              <strong>Focus</strong> is not running.
            </li>
            <li>
              macOS: open <strong>System Settings → Notifications → Google Chrome</strong>, allow notifications, and choose the{" "}
              <strong>Alerts</strong> style. Turn off any <strong>Focus</strong> mode.
            </li>
            <li>
              In Chrome, open <code>chrome://settings/content/notifications</code> and check that notifications are not blocked for everything.
            </li>
          </ul>

          <h4>The test notification works, but a new email brings none</h4>
          <p>
            PhishGuard only scores mail that arrives after automatic checks were turned on, and reads the mail server at the interval chosen on
            the Inbox page. Wait for that interval plus up to 30 seconds. With <strong>Notify for every new email</strong> off, only suspicious
            email is announced.
          </p>

          <h4>Load unpacked says the manifest file is missing</h4>
          <p>
            You chose the wrong folder. Choose the <code>extension</code> folder itself, the one that contains <code>manifest.json</code>, not
            the project folder around it.
          </p>
        </div>
      </section>
    </article>
  );
}
