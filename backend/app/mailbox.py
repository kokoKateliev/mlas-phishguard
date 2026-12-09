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
"""

from __future__ import annotations

import base64
import imaplib
import json
import logging
import os
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.app import inbox, models
from backend.app.schemas import InboxEmailIn
from ml.config import REPO_ROOT

log = logging.getLogger("phishguard.mailbox")
SERVICE = "phishguard-imap"
BATCH = 25
MIN_INTERVAL = 30
MAX_ALERTS = 500
_UID = re.compile(r"UID (\d+)")


def _dir() -> Path:
    return Path(os.environ.get("PHISHGUARD_MAILBOX_DIR", REPO_ROOT / "data" / "mailbox"))


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class MailboxError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


# --------------------------------------------------------------- credentials

class Secrets:
    """App password storage: OS keyring if usable, else memory; env var overrides."""

    def __init__(self) -> None:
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

    def storage(self) -> str:
        if os.environ.get("PHISHGUARD_IMAP_PASSWORD"):
            return "environment"
        return "keyring" if self._keyring() else "memory"

    def get(self, user: str) -> str | None:
        if os.environ.get("PHISHGUARD_IMAP_PASSWORD"):
            return os.environ["PHISHGUARD_IMAP_PASSWORD"]
        kr = self._keyring()
        if kr:
            try:
                return kr.get_password(SERVICE, user)
            except Exception:
                return None
        return self._memory.get(user)

    def set(self, user: str, password: str) -> str:
        kr = self._keyring()
        if kr:
            try:
                kr.set_password(SERVICE, user, password)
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
                kr.delete_password(SERVICE, user)
            except Exception:
                pass


# ---------------------------------------------------------------------- IMAP

def _connect(s: dict, password: str):
    """Open a read-only session. Tests replace this with a fake server."""
    try:
        conn = imaplib.IMAP4_SSL(s["host"], int(s["port"]), timeout=20)
    except (OSError, imaplib.IMAP4.error):
        raise MailboxError("connect_failed", "Could not reach the mail server. Check the host and port.") from None
    try:
        conn.login(s["username"], password)
    except imaplib.IMAP4.error:
        try:
            conn.logout()
        except Exception:
            pass
        raise MailboxError("login_failed", "The mail server refused the sign-in. Check the user name and app password.") from None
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


def _fetch(conn, uids: list[int]) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    if not uids:
        return out
    typ, data = conn.uid("FETCH", ",".join(map(str, uids)), "(UID BODY.PEEK[])")
    if typ != "OK":
        return out
    for i, item in enumerate(data):
        if not (isinstance(item, tuple) and len(item) >= 2):
            continue
        head = item[0].decode(errors="replace")
        if "UID " not in head and i + 1 < len(data) and isinstance(data[i + 1], bytes):
            head = data[i + 1].decode(errors="replace")  # some servers send UID after the message literal
        m = _UID.search(head)
        if m:
            out[int(m.group(1))] = item[1]
    return out


# --------------------------------------------------------------------- state

class Mailbox:
    def __init__(self) -> None:
        self.secrets = Secrets()
        self._lock = threading.RLock()
        self._state_lock = threading.Lock()
        self._job: dict[str, Any] | None = None
        self._job_thread: threading.Thread | None = None
        self._cancel = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        self._monitor_stop = threading.Event()
        self._monitor: dict[str, Any] = {"running": False}
        self.connect = _connect  # replaced in tests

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
        st["alerts"] = st["alerts"][-MAX_ALERTS:]
        tmp = self._state_path().with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=1), encoding="utf-8")
        tmp.replace(self._state_path())

    # ---------------------------------------------------------------- config
    def configure(self, host: str, port: int, username: str, password: str, folder: str) -> dict:
        s = {"host": host.strip(), "port": int(port), "username": username.strip(), "folder": folder.strip() or "INBOX"}
        conn = self.connect(s, password)  # test the sign-in before saving anything
        try:
            n = len(_search_uids(conn))
        finally:
            _logout(conn)
        self.stop_monitor()
        old = self.settings()
        if old and old.get("username") != s["username"]:
            self.secrets.delete(old["username"])
        where = self.secrets.set(s["username"], password)
        _dir().mkdir(parents=True, exist_ok=True)
        self._settings_path().write_text(json.dumps(s, indent=1), encoding="utf-8")
        if not old or (old.get("host"), old.get("username"), old.get("folder")) != (s["host"], s["username"], s["folder"]):
            self._save_state({"alerts": [], "next_alert_id": 1, "last_uid": None, "uidvalidity": None})
        log.info("mailbox configured (password storage: %s)", where)
        return {"messages": n, "password_storage": where}

    def forget(self) -> None:
        self.stop_monitor()
        self.cancel_job()
        s = self.settings()
        if s:
            self.secrets.delete(s["username"])
        for p in (self._settings_path(), self._state_path()):
            p.unlink(missing_ok=True)

    def _open(self):
        s = self.settings()
        if not s:
            raise MailboxError("not_configured", "No mailbox is connected yet.")
        pw = self.secrets.get(s["username"])
        if not pw:
            raise MailboxError("password_missing", "The app password is not stored (the API was restarted without a keyring). Enter it again.")
        return self.connect(s, pw)

    # ---------------------------------------------------------------- scoring
    def _score(self, uid: int, raw: bytes, model) -> dict:
        res = inbox.scan_email(InboxEmailIn(filename=f"uid-{uid}", content_base64=base64.b64encode(raw).decode()), model)
        return {"uid": uid, "subject": res.subject, "sender": res.sender, "date": res.date, "verdict": res.verdict,
                "max_score": res.max_score, "links_scored": res.links_scored, "links_flagged": res.links_flagged,
                "anchor_mismatches": res.anchor_mismatches,
                "flagged_links": [{"url": lnk.url, "positive_score": lnk.positive_score, "anchor_text": lnk.anchor_text,
                                   "anchor_mismatch": lnk.anchor_mismatch}
                                  for lnk in res.links if lnk.predicted_class == "phishing"][:10]}

    def _commit(self, rows: list[dict], model, source: str, last_uid: int | None = None, uidvalidity=None,
                set_uidvalidity: bool = False) -> None:
        """Add alerts and advance the monitor position in one locked read-modify-write."""
        with self._state_lock:
            st = self._state()
            for row in rows:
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
    def start_scan(self, configuration_id: str, limit: int | None) -> dict:
        model = self._model(configuration_id)
        with self._lock:
            if self._job and self._job["status"] == "running":
                raise MailboxError("scan_running", "A mailbox scan is already running.")
            conn = self._open()  # fail fast on bad credentials
            uids = _search_uids(conn)
            if limit:
                uids = uids[-limit:]  # most recent messages
            self._cancel.clear()
            self._job = {"status": "running", "configuration_id": configuration_id, "model_version": model.version,
                         "started_at_utc": _now(), "finished_at_utc": None, "total": len(uids), "done": 0,
                         "flagged": 0, "not_flagged": 0, "no_links": 0, "unreadable": 0, "error": None, "results": []}
            self._job_thread = threading.Thread(target=self._run_scan, args=(conn, uids, model), daemon=True)
            self._job_thread.start()
            return self.job()

    def _run_scan(self, conn, uids: list[int], model) -> None:
        job = self._job
        try:
            for i in range(0, len(uids), BATCH):
                if self._cancel.is_set():
                    job["status"] = "cancelled"
                    break
                raws = _fetch(conn, uids[i:i + BATCH])
                rows = []
                for uid in uids[i:i + BATCH]:
                    raw = raws.get(uid)
                    row = self._score(uid, raw, model) if raw is not None else {"uid": uid, "verdict": "unreadable"}
                    job[row["verdict"]] = job.get(row["verdict"], 0) + 1
                    if row["verdict"] == "flagged":
                        job["results"].append(row)
                        rows.append(row)
                    job["done"] += 1
                if rows:
                    self._commit(rows, model, "full_scan")
            if job["status"] == "running":
                job["status"] = "complete"
        except MailboxError as exc:
            job["status"], job["error"] = "failed", exc.message
        except Exception as exc:  # network drop etc.; no message content in the log
            log.warning("mailbox scan failed: %s", type(exc).__name__)
            job["status"], job["error"] = "failed", "The connection to the mail server was lost."
        finally:
            job["finished_at_utc"] = _now()
            _logout(conn)

    def cancel_job(self) -> None:
        self._cancel.set()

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
            for i in range(0, len(uids), BATCH):
                raws = _fetch(conn, uids[i:i + BATCH])
                rows = [self._score(uid, raws[uid], model) for uid in uids[i:i + BATCH] if uid in raws]
                self._commit(rows, model, "monitor", last_uid=uids[i:i + BATCH][-1], uidvalidity=uv, set_uidvalidity=True)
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

    # ----------------------------------------------------------------- alerts
    def alerts(self, after_id: int = 0) -> list[dict]:
        return [a for a in self._state()["alerts"] if a["id"] > after_id]

    def clear_alerts(self) -> None:
        with self._state_lock:
            st = self._state()
            st["alerts"] = []
            self._save_state(st)

    def status(self) -> dict:
        s = self.settings()
        return {"configured": bool(s), "host": s and s["host"], "port": s and s["port"], "username": s and s["username"],
                "folder": s and s["folder"], "password_stored": bool(s and self.secrets.get(s["username"])),
                "password_storage": self.secrets.storage(), "monitor": self.monitor(), "job": self.job(),
                "alerts": len(self._state()["alerts"])}


def _logout(conn) -> None:
    try:
        conn.logout()
    except Exception:
        pass


mailbox = Mailbox()
