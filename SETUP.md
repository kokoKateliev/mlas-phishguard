# PhishGuard local setup

You can start the app with demo models before downloading any datasets. When you want to scan real links or connect a mailbox, switch to trained models.

## 1. Install dependencies

Use Python 3.12 and Node.js 22 with npm. Those are the versions used by the project's CI. Git is only needed if you have to clone the repository.

```bash
git clone https://github.com/kokoKateliev/mlas-phishguard.git
cd mlas-phishguard
```

Run the commands below from the repository root, the folder containing `README.md` and `requirements.txt`.

**Windows PowerShell**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm ci --prefix frontend
```

If `py` is unavailable and `python --version` shows Python 3.12, use `python -m venv .venv` for the first command.

**macOS or Linux**

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
npm ci --prefix frontend
```

## 2. Run the app

Open two terminals in the repository root and keep both running.

**Terminal 1 · Backend with demo models**

Windows PowerShell:

```powershell
$env:PHISHGUARD_ENABLE_MOCK = "1"
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

macOS or Linux:

```bash
PHISHGUARD_ENABLE_MOCK=1 .venv/bin/python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 · Frontend**

```bash
npm --prefix frontend run dev -- --hostname 127.0.0.1 --port 3000
```

Open [PhishGuard](http://localhost:3000), enter `https://example.com` in the Scanner, and select **Analyze**. Look for rows labeled **demo**. Demo scores only exercise the interface and should never guide a decision about a real link.

The [API health page](http://localhost:8000/api/v1/health) confirms that the backend is responding. [API documentation](http://localhost:8000/docs) is also available locally. Press **Ctrl+C** in each terminal to stop the app.

## 3. Use trained models

A fresh clone includes model manifests and saved evaluation data. Model binaries are generated locally. If you already have trusted model artifacts, place each binary and its matching manifest together under `artifacts/models/<configuration-id>/`. Include any companion files listed in the manifest. The backend checks the hashes before serving models.

To train models from data, follow the [dataset and training steps in the README](README.md#usage-and-reproducing-the-results). Train the full feature configurations for the Scanner and the host-only configurations if you want the Inbox's host-only fallback. The README also covers generating the evaluation and Offline Lab results.

Stop the backend and restart without the demo flag after installing or training models. On Windows, clear the flag in the same terminal first:

```powershell
Remove-Item Env:PHISHGUARD_ENABLE_MOCK -ErrorAction SilentlyContinue
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

On macOS or Linux, rerun the backend command without the `PHISHGUARD_ENABLE_MOCK=1` prefix. If you previously exported the flag, run `unset PHISHGUARD_ENABLE_MOCK` first. Restart the backend whenever you replace model artifacts, then reload the browser.

## 4. Set up the Inbox

You can review a saved email without connecting an account. Open **Inbox → Upload email files (.eml)**, choose an exported message, then scan it. Expand **Review links** and select **Inspect** to see a link's address and mark it **Safe** or **Phishing** for future scans.

To connect your mailbox, use a trained model and open the Inbox page. The Guard helmet on other pages opens the same controls.

### Gmail

1. Enable 2-Step Verification and [create a Google app password](https://support.google.com/accounts/answer/185833). Some managed or protected accounts may disable app passwords.
2. On the Inbox page, choose **Gmail**, enter your email address and the app password, then select **Connect mailbox**.

### Outlook

1. Register PhishGuard in [Microsoft Entra](https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade). To support personal and work accounts, choose **Accounts in any organizational directory and personal Microsoft accounts**.
2. Under **Authentication**, add a **Mobile and desktop applications** platform with the custom redirect URI `http://localhost:3000/inbox`. Set **Allow public client flows** to **Yes**. The app uses a client ID without a client secret. [Microsoft's redirect setup guide](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-redirect-uri)
3. If setting permissions in the portal, add the delegated **Office 365 Exchange Online** permission `IMAP.AccessAsUser.All`. PhishGuard requests this and `offline_access` at sign-in. Your workplace may require administrator consent. [Microsoft's OAuth for IMAP guide](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth)
4. Copy the **Application (client) ID**. In the backend terminal, set it before starting or restarting the API:

   Windows PowerShell:
   ```powershell
   $env:PHISHGUARD_OUTLOOK_CLIENT_ID = "your-application-client-id"
   ```

   macOS or Linux:
   ```bash
   export PHISHGUARD_OUTLOOK_CLIENT_ID="your-application-client-id"
   ```

5. [Enable IMAP in Outlook.com](https://support.microsoft.com/en-us/outlook/settings-for-imap4-access-to-microsoft-personal-email-accounts) if it is disabled. Open the app at [http://localhost:3000/inbox](http://localhost:3000/inbox). On the Inbox page, choose **Outlook**, enter your email address, and select **Sign in with Outlook**. Choose the same account on Microsoft's sign-in page.

For either provider, choose **Check inbox now** for existing messages or **Turn on automatic checks** for incoming mail. Leave the backend running for automatic checks. New alerts appear on the Inbox page and on the helmet badge elsewhere while the web app is open. To get desktop notifications even while the web app is closed, load the [PhishGuard Chrome extension](extension/README.md). Mailbox access is read-only. Sign-in credentials are held in the system credential store when available, or in memory until the backend exits.

## 5. Why an email was flagged

Each flagged email in the Inbox, and each mailbox alert, lists plain-language reasons. They are computed on your PC; nothing
from the mailbox is sent anywhere.

1. **Model reasons** (`ml/explain.py`). For every flagged link, the three URL features that pushed its score up the most,
   measured with SHAP on the model that scored the link: exact TreeSHAP for Random Forests and the exact linear SHAP value
   (coefficient times standardized value) for Logistic Regression. For the blend, only its Random Forest half is broken down.
   Each feature becomes a sentence that states the fact the model weighed, such as "The domain name contains 2 hyphens".
   The email shows the reasons of its highest-scoring flagged link.
2. **Warning signs** (`ml/email_rules.py`). Separate checks on the email: SPF, DKIM or DMARC failures in the receiving
   server's Authentication-Results header, a flagged link on a different domain from the sender, a lookalike of a
   well-known brand (paypa1.com, paypal-secure.com), a URL shortener, link text that shows a different site, and pressure
   wording such as "verify your account". They explain; they never change a verdict or a score.

Reasons need `shap`, which is in `requirements.txt`.

## Troubleshooting

| What you see | What to check |
| --- | --- |
| The site opens but cannot load models | Open the [API health page](http://localhost:8000/api/v1/health). Check that the backend terminal is still running and that you opened the site at `http://localhost:3000`. |
| Models are unavailable | Check that each model directory contains the binary and matching manifest. Restart the backend and inspect the reason at [the local models endpoint](http://localhost:8000/api/v1/models). For a UI-only run, restart with the demo flag instead. |
| A port is already in use | Stop the other process using the port, or choose another. If you change the web port, set `PHISHGUARD_FRONTEND_ORIGIN` in the backend shell to the exact browser origin and update the Outlook redirect URI if used. If you change the API port, set `NEXT_PUBLIC_API_BASE` in the frontend shell before starting Next.js. |
| Outlook sign-in stays disabled | Set `PHISHGUARD_OUTLOOK_CLIENT_ID` in the backend shell, restart the backend, and reload the page. Use `localhost` in the browser because Outlook uses the registered callback. |
| Outlook opens Microsoft but cannot connect the mailbox | Check the registered redirect URI, use the same account you entered in PhishGuard, and confirm IMAP is enabled for that account. The upload option works without a mailbox connection. |
