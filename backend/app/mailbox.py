"""Connected mailbox (IMAP): full-mailbox scan and a monitor for new mail.

The API runs on the user's own machine (127.0.0.1). Credentials are entered
in the app and handled like this:
  * the app password goes to the operating system's credential store through
    `keyring` (Windows Credential Manager, macOS Keychain, Secret Service);
    if no store is available it is kept in memory only, until the API stops;
    PHISHGUARD_IMAP_PASSWORD (for example from a git-ignored .env) is used if set;
  * host, port, user name and folder are saved in data/mailbox/settings.json
    (git-ignored, no password);
  * the password is never returned by the API, written to a file or logged.

The mailbox is opened read-only (EXAMINE) and messages are fetched with
BODY.PEEK[], so nothing is marked as read, moved or deleted. Links are scored
as text, exactly as in the Inbox upload; nothing is opened or fetched.

Results of flagged emails (subject, sender, flagged links) are kept in
data/mailbox/state.json on this machine so alerts survive a restart.
A short list of every email the monitor scored (flagged or not) is kept in
memory only, for the browser extension's "new email" notifications.
"""

from __future__ import annotations

import base64
import imaplib
import json
import logging
import math
import os
import re
import ssl
import threading
import time
import uuid
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.app import inbox, models, outlook
from backend.app.errors import MailboxError
from backend.app.schemas import InboxEmailIn
from ml.config import REPO_ROOT
from ml.parse import URLRejected, parse_url

log = logging.getLogger("phishguard.mailbox")
SERVICE = "phishguard-imap"
BATCH = 25
BATCH_BYTES = 8 * 1024 * 1024      # at most this much mail per fetch
LARGE_BYTES = 2 * 1024 * 1024      # bigger messages are fetched partly (header + start of body)
PARTIAL_BYTES = 1024 * 1024
SOCKET_TIMEOUT = 120
RETRIES = 4                        # reconnects per batch before a message is counted as unreadable
MIN_INTERVAL = 30
RECENT_MAX = 100  # emails kept in memory for GET /api/v1/mailbox/recent
_UID = re.compile(r"UID (\d+)")
def _sleep(seconds: float, stop: threading.Event | None = None) -> None:
    """Back off before a reconnect; returns early when stop is set (patched in tests)."""
    if stop is None:
        time.sleep(seconds)
    else:
        stop.wait(seconds)
_SIZE = re.compile(r"RFC822\.SIZE (\d+)")


def _dir() -> Path:
    return Path(os.environ.get("PHISHGUARD_MAILBOX_DIR", REPO_ROOT / "data" / "mailbox"))


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------- credentials

class Secrets:
    """Keep passwords and Outlook refresh tokens in separate credential namespaces."""

    def __init__(self, service: str = SERVICE) -> None:
        self._service = service
        self._memory: dict[str, str] = {}

    @staticmethod
    def _keyring():
        try:
            import keyring
            from keyring.backends import fail
            kr = keyring.get_keyring()
            return None if isinstance(kr, fail.Keyring) or os.environ.get("PHISHGUARD_NO_KEYRING") == "1" else keyring
        except Exception:
            return None

    def _environment_password(self) -> str | None:
        return os.environ.get("PHISHGUARD_IMAP_PASSWORD") if self._service == SERVICE else None

    def storage(self, user: str | None = None) -> str:
        if self._environment_password():
            return "environment"
        if user in self._memory:
            return "memory"
        return "keyring" if self._keyring() else "memory"

    def get(self, user: str) -> str | None:
        if password := self._environment_password():
            return password
        if user in self._memory:
            return self._memory[user]
        kr = self._keyring()
        if kr:
            try:
                return kr.get_password(self._service, user)
            except Exception:
                return None
        return None

    def set(self, user: str, password: str) -> str:
        kr = self._keyring()
        if kr:
            try:
                kr.set_password(self._service, user, password)
                self._memory.pop(user, None)
                return "keyring"
            except Exception:
                pass
        self._memory[user] = password
        return "memory"

    def delete(self, user: str) -> None:
        self._memory.pop(user, None)
        kr = self._keyring()
        if kr:
            try:
                kr.delete_password(self._service, user)
            except Exception:
                pass


# ---------------------------------------------------------------------- IMAP

def _connect(s: dict, password: str):
    """Open a read-only session. Tests replace this with a fake server."""
    oauth = s.get("auth") == "outlook"
    try:
        host, port = (outlook.HOST, 993) if oauth else (s["host"], int(s["port"]))
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(), timeout=20)
    except (OSError, imaplib.IMAP4.error):
        raise MailboxError("connect_failed", "Could not reach the mail server. Check the host and port.") from None
    try:
        if oauth:
            # Only send the token in the first SASL response. Abort any follow-up challenge.
            responses = iter([f"user={s['username']}\x01auth=Bearer {password}\x01\x01".encode()])
            conn.authenticate("XOAUTH2", lambda _: next(responses, None))
        else:
            conn.login(s["username"], password)
    except imaplib.IMAP4.error:
        try:
            conn.logout()
        except Exception:
            pass
        message = ("Outlook refused mailbox access. Check that you signed in to the email address entered and that IMAP is enabled."
                   if oauth else "The mail server refused the sign-in. Check the user name and app password.")
        raise MailboxError("login_failed", message) from None
    try:
        conn.sock.settimeout(SOCKET_TIMEOUT)  # reading a batch of large messages can take longer than the connect timeout
    except (AttributeError, OSError):
        pass
    typ, _ = conn.select(_quote(s.get("folder") or "INBOX"), readonly=True)
    if typ != "OK":
        conn.logout()
        raise MailboxError("folder_not_found", "That folder does not exist on the server.")
    return conn


def _quote(folder: str) -> str:
    return '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _uidvalidity(conn) -> str | None:
    try:
        typ, data = conn.response("UIDVALIDITY")
        return data[0].decode() if data and data[0] else None
    except Exception:
        return None


def _search_uids(conn, since_uid: int | None = None) -> list[int]:
    crit = f"UID {since_uid + 1}:*" if since_uid else "ALL"
    typ, data = conn.uid("SEARCH", None, crit)
    if typ != "OK" or not data or data[0] is None:
        return []
    uids = sorted(int(x) for x in data[0].split())
    return [u for u in uids if since_uid is None or u > since_uid]  # "n:*" always returns the last message


def _sizes(conn, uids: list[int]) -> dict[int, int]:
    """Message sizes (RFC822.SIZE), so large messages can be fetched partly and batches kept small."""
    out: dict[int, int] = {}
    for i in range(0, len(uids), 500):
        typ, data = conn.uid("FETCH", ",".join(map(str, uids[i:i + 500])), "(UID RFC822.SIZE)")
        if typ != "OK":
            continue
        for item in data:
            line = (item[0] if isinstance(item, tuple) else item or b"").decode(errors="replace")
            u, z = _UID.search(line), _SIZE.search(line)
            if u and z:
                out[int(u.group(1))] = int(z.group(1))
    return out


def _fetch(conn, uids: list[int], partial: bool = False) -> dict[int, bytes]:
    """Fetch whole messages, or for large ones only the header and the first PARTIAL_BYTES of the body.

    BODY.PEEK never sets the \\Seen flag. Links sit in the text parts, which come before attachments,
    so a partial body keeps them while skipping most attachment bytes."""
    out: dict[int, bytes] = {}
    if not uids:
        return out
    what = f"(UID BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.{PARTIAL_BYTES}>)" if partial else "(UID BODY.PEEK[])"
    typ, data = conn.uid("FETCH", ",".join(map(str, uids)), what)
    if typ != "OK":
        return out
    cur, pending = None, []
    for i, item in enumerate(data):
        if not (isinstance(item, tuple) and len(item) >= 2):
            continue
        head = item[0].decode(errors="replace")
        m = _UID.search(head)
        if not m and i + 1 < len(data) and isinstance(data[i + 1], bytes):
            m = _UID.search(data[i + 1].decode(errors="replace"))  # some servers send UID after the literal
        new_message = bool(re.match(r"^\d+ \(", head))
        if m:
            cur = int(m.group(1))
        elif new_message:
            cur = None
        if cur is None:
            pending.append(item[1])
            continue
        if pending:
            out[cur] = b"".join(pending)
            pending = []
        out[cur] = out.get(cur, b"") + item[1]
    return out


def _batches(uids: list[int], sizes: dict[int, int]) -> list[tuple[list[int], bool]]:
    """Group UIDs into fetches of at most BATCH messages and BATCH_BYTES; large messages go alone, partly."""
    out, cur, cur_bytes = [], [], 0
    for u in uids:
        z = sizes.get(u, 0)
        if z > LARGE_BYTES:
            out.append(([u], True))
            continue
        if cur and (len(cur) >= BATCH or cur_bytes + z > BATCH_BYTES):
            out.append((cur, False))
            cur, cur_bytes = [], 0
        cur.append(u)
        cur_bytes += z
    if cur:
        out.append((cur, False))
    return out


# --------------------------------------------------------------------- state

class Mailbox:
    def __init__(self) -> None:
        self.secrets = Secrets()
        self.outlook_secrets = Secrets("phishguard-outlook")
        self._outlook_lock = threading.Lock()
        self._lock = threading.RLock()
        self._state_lock = threading.Lock()
        self._job: dict[str, Any] | None = None
        self._job_thread: threading.Thread | None = None
        self._cancel = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        self._monitor_stop = threading.Event()
        self._monitor: dict[str, Any] = {"running": False}
        self.connect = _connect  # replaced in tests
        self._trusted: set[str] = set()
        # Every email the monitor scored, newest last; memory only (see recent()).
        self._recent: deque[dict] = deque(maxlen=RECENT_MAX)
        self._recent_seq = 0
        self._recent_lock = threading.Lock()
        self.instance = uuid.uuid4().hex  # changes on restart, so clients know seq numbers started over

    # ------------------------------------------------------------ persistence
    def _settings_path(self) -> Path:
        return _dir() / "settings.json"

    def _state_path(self) -> Path:
        return _dir() / "state.json"

    def settings(self) -> dict | None:
        p = self._settings_path()
        try:
            return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
        except (OSError, json.JSONDecodeError):
            return None

    def _state(self) -> dict:
        p = self._state_path()
        try:
            if p.exists():
                return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
        return {"alerts": [], "next_alert_id": 1, "last_uid": None, "uidvalidity": None}

    def _save_state(self, st: dict) -> None:
        _dir().mkdir(parents=True, exist_ok=True)
        tmp = self._state_path().with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=1), encoding="utf-8")
        tmp.replace(self._state_path())

    # ---------------------------------------------------------------- config
    def _credentials(self, settings: dict | None) -> Secrets:
        return self.outlook_secrets if settings and settings.get("auth") == "outlook" else self.secrets

    def configure(self, host: str, port: int, username: str, password: str, folder: str) -> dict:
        s = {"host": host.strip(), "port": int(port), "username": username.strip(), "folder": folder.strip() or "INBOX"}
        return self._configure(s, password, password)

    def configure_outlook(self, state: str, code: str) -> dict:
        username, access, refresh = outlook.complete(state, code)
        s = {"host": outlook.HOST, "port": 993, "username": username, "folder": "INBOX", "auth": "outlook"}
        return self._configure(s, access, refresh)

    def _configure(self, s: dict, test_credential: str, stored_credential: str) -> dict:
        conn = self.connect(s, test_credential)  # test before saving anything
        try:
            n = len(_search_uids(conn))
        finally:
            _logout(conn)
        with self._lock:
            if self._job and self._job["status"] == "running":
                raise MailboxError("scan_running", "Finish the mailbox scan before changing the connection.")
            self.stop_monitor()
            with self._outlook_lock:
                old = self.settings()
                if old and (old["username"], old.get("auth")) != (s["username"], s.get("auth")):
                    self._credentials(old).delete(old["username"])
                where = self._credentials(s).set(s["username"], stored_credential)
                _dir().mkdir(parents=True, exist_ok=True)
                self._settings_path().write_text(json.dumps(s, indent=1), encoding="utf-8")
            if not old or any(old.get(key) != s.get(key) for key in ("host", "username", "folder", "auth")):
                self._job = None
                with self._state_lock:
                    self._save_state({"alerts": [], "next_alert_id": 1, "last_uid": None, "uidvalidity": None})
                self.clear_recent()
        log.info("mailbox configured (credential storage: %s)", where)
        return {"messages": n, "password_storage": where}

    def forget(self) -> None:
        self.stop_monitor()
        self.cancel_job()
        with self._outlook_lock:
            s = self.settings()
            if s:
                self._credentials(s).delete(s["username"])
            for p in (self._settings_path(), self._state_path()):
                p.unlink(missing_ok=True)
        self.clear_recent()

    def _open(self):
        with self._outlook_lock:
            s = self.settings()
            if not s:
                raise MailboxError("not_configured", "No mailbox is connected yet.")
            credentials = self._credentials(s)
            secret = credentials.get(s["username"])
            if not secret:
                raise MailboxError("password_missing", "The mailbox credentials are missing. Disconnect and sign in again.")
            if s.get("auth") == "outlook":
                access, refresh = outlook.refresh_access(secret)
                if refresh != secret:
                    credentials.set(s["username"], refresh)
                secret = access
        return self.connect(s, secret)

    # ---------------------------------------------------------------- scoring
    def _score(self, uid: int, raw: bytes, model) -> dict:
        res = inbox.scan_email(InboxEmailIn(filename=f"uid-{uid}", content_base64=base64.b64encode(raw).decode()), model,
                               self._trusted)
        return {"uid": uid, "subject": res.subject, "sender": res.sender, "date": res.date, "verdict": res.verdict,
                "verdict_raw": res.verdict_raw, "links_flagged_raw": res.links_flagged_raw,
                "links_not_assessed": res.links_not_assessed,
                "max_score": res.max_score, "links_total": res.links_total, "links_scored": res.links_scored,
                "links_flagged": res.links_flagged,
                "anchor_mismatches": res.anchor_mismatches, "reasons": [r.model_dump() for r in res.reasons],
                "flagged_links": [{"url": lnk.url, "positive_score": lnk.positive_score, "anchor_text": lnk.anchor_text,
                                   "anchor_mismatch": lnk.anchor_mismatch, "destination": lnk.destination,
                                   "reasons": [r.model_dump() for r in lnk.reasons]}
                                  for lnk in res.links if lnk.predicted_class == "phishing"]}

    @staticmethod
    def _diagnose_alert_links(rows: list[dict]) -> None:
        """Snapshot a second opinion from each available trained model for flagged links."""
        links: dict[str, list[dict]] = {}
        for row in rows:
            if row["verdict"] == "flagged":
                for link in row["flagged_links"]:
                    links.setdefault(link.get("destination") or link["url"], []).append(link)
        if not links:
            return

        parsed, groups = [], []
        for url, group in links.items():
            try:
                address = parse_url(url, missing_scheme="reject")
            except URLRejected:
                continue
            parsed.append(address)
            groups.append(group)
        if not parsed:
            return

        for model in models.registry.all():
            if model.mock or models.unavailable_reason(model) is not None:
                continue
            try:
                scores = list(zip(groups, model.score_many(parsed), strict=True))
            except Exception:
                log.warning("Mailbox alert diagnostics failed for model %s", model.configuration_id)
                continue
            for group, score in scores:
                score = float(score)
                if math.isfinite(score):
                    for link in group:
                        link.setdefault("diagnostics", []).append({
                            "configuration_id": model.configuration_id, "label": model.label, "score": score,
                            "threshold": model.threshold, "flagged": score >= model.threshold,
                        })

    def _commit(self, rows: list[dict], model, source: str, last_uid: int | None = None, uidvalidity=None,
                set_uidvalidity: bool = False) -> None:
        """Add alerts and advance the monitor position in one locked read-modify-write."""
        alert_rows = [{**row, "flagged_links": [dict(link) for link in row["flagged_links"]]}
                      for row in rows if row["verdict"] == "flagged"]
        self._diagnose_alert_links(alert_rows)
        with self._state_lock:
            st = self._state()
            for row in alert_rows:
                self._alert(st, row, model, source)
            if last_uid is not None:
                st["last_uid"] = max(st.get("last_uid") or 0, last_uid)
            if set_uidvalidity:
                st["uidvalidity"] = uidvalidity
            self._save_state(st)

    def _alert(self, st: dict, row: dict, model, source: str) -> None:
        if row["verdict"] != "flagged":
            return
        if any(a["uid"] == row["uid"] and a["configuration_id"] == model.configuration_id for a in st["alerts"]):
            return
        st["alerts"].append({"id": st["next_alert_id"], "created_at_utc": _now(), "source": source,
                             "configuration_id": model.configuration_id, "model_version": model.version,
                             "threshold": model.threshold, **row})
        st["next_alert_id"] += 1

    @staticmethod
    def _model(configuration_id: str):
        m = models.registry.get(configuration_id)
        if m is None:
            raise MailboxError("unknown_model", "Unknown model configuration.")
        if models.unavailable_reason(m) is not None:
            raise MailboxError("model_unavailable", "This model is not available right now.")
        return m

    # --------------------------------------------------------- full scan job
    def start_scan(self, configuration_id: str, limit: int | None, resume: bool = False) -> dict:
        model = self._model(configuration_id)
        with self._lock:
            if self._job and self._job["status"] == "running":
                raise MailboxError("scan_running", "A mailbox scan is already running.")
            prev = self._job if resume and self._job and self._job.get("last_uid") and self._job["status"] in ("failed", "cancelled") \
                and self._job["configuration_id"] == configuration_id else None
            conn = self._open()  # fail fast on bad credentials
            uids = _search_uids(conn)
            if limit and not prev:
                uids = uids[-limit:]  # most recent messages
            if prev:
                uids = [u for u in uids if u > prev["last_uid"] and (prev.get("first_uid") is None or u >= prev["first_uid"])]
            self._cancel.clear()
            base = {k: prev.get(k, 0) for k in ("done", "flagged", "flagged_raw", "not_flagged", "no_links", "unreadable", "reconnects",
                                         "links_total", "links_flagged")} \
                if prev else {}
            self._job = {"status": "running", "configuration_id": configuration_id, "model_version": model.version,
                         "started_at_utc": prev["started_at_utc"] if prev else _now(), "finished_at_utc": None,
                         "total": (prev["done"] if prev else 0) + len(uids), "done": 0, "flagged": 0, "not_flagged": 0,
                         "no_links": 0, "unreadable": 0, "reconnects": 0, "flagged_raw": 0, "links_total": 0, "links_flagged": 0,
                         "error": None,
                         "policy": inbox.POLICY_VERSION, "threshold": inbox.policy_threshold(model), "threshold_raw": model.threshold,
                         "results": list(prev["results"]) if prev else [], "cancel_requested": False, "last_uid": prev["last_uid"] if prev else None,
                         "first_uid": prev.get("first_uid") if prev else (uids[0] if uids else None), "resumed": bool(prev),
                         **base}
            self._job_thread = threading.Thread(target=self._run_scan, args=(conn, uids, model), daemon=True)
            self._job_thread.start()
            return self.job()

    def _fetch_retry(self, conn, uids: list[int], partial: bool, job: dict | None = None):
        """Fetch with reconnects. Returns (conn, {uid: bytes}); a message that still fails is left out."""
        for attempt in range(RETRIES + 1):
            try:
                return conn, _fetch(conn, uids, partial)
            except (OSError, imaplib.IMAP4.abort, imaplib.IMAP4.error, EOFError) as exc:
                log.info("mailbox fetch failed (%s), attempt %d", type(exc).__name__, attempt + 1)
                if job is not None:
                    job["reconnects"] = job.get("reconnects", 0) + 1
                _logout(conn)
                if self._cancel.is_set():
                    return conn, {}
                _sleep(min(30, 2 ** attempt), self._cancel)
                if self._cancel.is_set():
                    return conn, {}
                conn = self._open()  # raises MailboxError if the sign-in itself now fails
        if len(uids) > 1:  # one bad message should not sink the batch: try them one by one
            out = {}
            for u in uids:
                if self._cancel.is_set():
                    break
                conn, one = self._fetch_retry(conn, [u], True, job)
                out.update(one)
            return conn, out
        return conn, {}

    def _run_scan(self, conn, uids: list[int], model) -> None:
        job = self._job
        self._trusted = set(inbox.trusted_domains())
        try:
            sizes = _sizes(conn, uids)
            for batch, partial in _batches(uids, sizes):
                if self._cancel.is_set():
                    job["status"] = "cancelled"
                    break
                conn, raws = self._fetch_retry(conn, batch, partial, job)
                rows = []
                for uid in batch:
                    if self._cancel.is_set():  # stop between emails, not only between batches
                        break
                    raw = raws.get(uid)
                    row = self._score(uid, raw, model) if raw is not None else {"uid": uid, "verdict": "unreadable"}
                    job[row["verdict"]] = job.get(row["verdict"], 0) + 1
                    job["flagged_raw"] = job.get("flagged_raw", 0) + int(row.get("verdict_raw") == "flagged")
                    job["links_total"] = job.get("links_total", 0) + row.get("links_total", 0)
                    job["links_flagged"] = job.get("links_flagged", 0) + row.get("links_flagged", 0)
                    if row["verdict"] == "flagged":
                        job["results"].append(row)
                        rows.append(row)
                    job["done"] += 1
                    job["last_uid"] = uid
                if rows:
                    self._commit(rows, model, "full_scan")
                if self._cancel.is_set():
                    job["status"] = "cancelled"
                    break
            if job["status"] == "running":
                job["status"] = "complete"
        except MailboxError as exc:
            job["status"], job["error"] = "failed", exc.message
        except Exception as exc:  # no message content in the log or the job
            log.warning("mailbox scan failed: %s", type(exc).__name__)
            job["status"] = "failed"
            job["error"] = (f"The connection to the mail server was lost ({type(exc).__name__}) after {job['done']} emails "
                            f"and {RETRIES} reconnect attempts. Start the scan again to continue.")
        finally:
            job["finished_at_utc"] = _now()
            _logout(conn)

    def cancel_job(self) -> None:
        self._cancel.set()
        if self._job and self._job["status"] == "running":
            self._job["cancel_requested"] = True

    def job(self) -> dict | None:
        if not self._job:
            return None
        j = dict(self._job)
        j["results"] = sorted(j["results"], key=lambda r: -(r.get("max_score") or 0))[:200]
        return j

    # ---------------------------------------------------------------- monitor
    def start_monitor(self, configuration_id: str, interval: int) -> dict:
        model = self._model(configuration_id)
        interval = max(MIN_INTERVAL, int(interval))
        conn = self._open()
        try:
            with self._state_lock:
                st = self._state()
            uv = _uidvalidity(conn)
            if st.get("uidvalidity") != uv or st.get("last_uid") is None:
                uids = _search_uids(conn)  # watch only mail arriving from now on
                with self._state_lock:
                    st = self._state()
                    st["last_uid"], st["uidvalidity"] = (uids[-1] if uids else 0), uv
                    self._save_state(st)
        finally:
            _logout(conn)
        self.stop_monitor()
        self._monitor_stop.clear()
        self._monitor = {"running": True, "configuration_id": configuration_id, "model_version": model.version,
                         "interval_seconds": interval, "started_at_utc": _now(), "last_check_utc": None,
                         "last_error": None, "checked": 0}
        self._monitor_thread = threading.Thread(target=self._run_monitor, args=(model, interval), daemon=True)
        self._monitor_thread.start()
        return self.monitor()

    def check_new_mail(self, model) -> int:
        """One monitor pass: score mail that arrived since the last seen UID. Returns the number of new messages."""
        self._trusted = set(inbox.trusted_domains())
        conn = self._open()
        try:
            with self._state_lock:
                st = self._state()
            uv = _uidvalidity(conn)
            last = st.get("last_uid") if st.get("uidvalidity") in (None, uv) else None  # renumbered folder: restart
            if last is None:
                allu = _search_uids(conn)
                self._commit([], model, "monitor", last_uid=allu[-1] if allu else 0, uidvalidity=uv, set_uidvalidity=True)
                return 0
            uids = _search_uids(conn, last)
            for batch, partial in _batches(uids, _sizes(conn, uids)):
                conn, raws = self._fetch_retry(conn, batch, partial)
                rows = [self._score(uid, raws[uid], model) for uid in batch if uid in raws]
                self._commit(rows, model, "monitor", last_uid=batch[-1], uidvalidity=uv, set_uidvalidity=True)
                self._remember(rows, model)
            return len(uids)
        finally:
            _logout(conn)

    def _run_monitor(self, model, interval: int) -> None:
        while not self._monitor_stop.is_set():
            try:
                n = self.check_new_mail(model)
                self._monitor["checked"] += n
                self._monitor["last_error"] = None
            except MailboxError as exc:
                self._monitor["last_error"] = exc.message
            except Exception as exc:
                log.warning("mailbox monitor check failed: %s", type(exc).__name__)
                self._monitor["last_error"] = "The last check could not reach the mail server; it will retry."
            self._monitor["last_check_utc"] = _now()
            self._monitor_stop.wait(interval)

    def stop_monitor(self) -> None:
        self._monitor_stop.set()
        t = self._monitor_thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=5)
        self._monitor = {"running": False} if not self._monitor.get("running") else {**self._monitor, "running": False}

    def monitor(self) -> dict:
        return dict(self._monitor)

    # ------------------------------------------------------ recent new mail
    def _remember(self, rows: list[dict], model) -> None:
        with self._recent_lock:
            for row in rows:
                self._recent_seq += 1
                self._recent.append({
                    "seq": self._recent_seq, "received_at_utc": _now(), "uid": row["uid"],
                    "subject": row.get("subject"), "sender": row.get("sender"), "date": row.get("date"),
                    "verdict": row["verdict"], "max_score": row.get("max_score"),
                    "links_flagged": row.get("links_flagged", 0), "configuration_id": model.configuration_id,
                })

    def recent(self, after_seq: int = 0) -> dict:
        """Emails the monitor scored since after_seq (flagged or not), oldest first."""
        with self._recent_lock:
            return {"instance": self.instance, "latest_seq": self._recent_seq,
                    "emails": [dict(e) for e in self._recent if e["seq"] > after_seq]}

    def clear_recent(self) -> None:
        with self._recent_lock:
            self._recent.clear()

    # ----------------------------------------------------------------- alerts
    def alerts(self, after_id: int = 0) -> list[dict]:
        return [{**a, "flagged_links": [{k: v for k, v in link.items() if k != "diagnostics"} for link in a.get("flagged_links", [])]}
                for a in self._state()["alerts"] if a["id"] > after_id]

    def alert(self, alert_id: int) -> dict:
        for alert in self._state()["alerts"]:
            if alert["id"] == alert_id:
                return alert
        raise MailboxError("alert_not_found", "This alert is no longer available.")

    def clear_alerts(self) -> None:
        with self._state_lock:
            st = self._state()
            st["alerts"] = []
            self._save_state(st)

    def status(self) -> dict:
        s = self.settings()
        credentials = self._credentials(s)
        return {"configured": bool(s), "host": s and s["host"], "port": s and s["port"], "username": s and s["username"],
                "folder": s and s["folder"], "password_stored": bool(s and credentials.get(s["username"])),
                "password_storage": credentials.storage(s and s["username"]), "monitor": self.monitor(), "job": self.job(),
                "auth": s and s.get("auth", "password"), "outlook_available": bool(outlook.client_id()),
                "alerts": len(self._state()["alerts"])}


def _logout(conn) -> None:
    try:
        conn.logout()
    except Exception:
        pass


mailbox = Mailbox()
