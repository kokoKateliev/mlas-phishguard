"""Microsoft authorization code flow for the local Outlook mailbox connector."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from backend.app.errors import MailboxError

HOST = "outlook.office365.com"
AUTHORITY = "https://login.microsoftonline.com/common/oauth2/v2.0"
SCOPE = "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"
TTL = 600
_MAX_PENDING = 16
_pending: dict[str, tuple[float, str, str, str]] = {}
_lock = threading.Lock()


def client_id() -> str:
    return os.environ.get("PHISHGUARD_OUTLOOK_CLIENT_ID", "").strip()


def start(username: str, origin: str) -> dict[str, str]:
    app_id = client_id()
    if not app_id:
        raise MailboxError("outlook_unavailable", "Outlook sign-in needs a Microsoft Entra application client ID.")
    if urlsplit(origin).hostname != "localhost":
        raise MailboxError("outlook_unavailable", "Open PhishGuard on localhost to sign in to Outlook.")
    redirect = origin.rstrip("/") + "/inbox"
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    now = time.monotonic()
    with _lock:
        for key in [key for key, flow in _pending.items() if flow[0] <= now]:
            del _pending[key]
        if len(_pending) >= _MAX_PENDING:
            del _pending[next(iter(_pending))]
        _pending[state] = (now + TTL, username, verifier, redirect)
    query = urlencode({
        "client_id": app_id,
        "response_type": "code",
        "response_mode": "query",
        "redirect_uri": redirect,
        "scope": SCOPE,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "login_hint": username,
        "prompt": "select_account",
    })
    return {"authorize_url": f"{AUTHORITY}/authorize?{query}", "state": state}


def _token(**fields: str) -> dict:
    app_id = client_id()
    if not app_id:
        raise MailboxError("outlook_unavailable", "Outlook sign-in needs a Microsoft Entra application client ID.")
    req = Request(f"{AUTHORITY}/token", data=urlencode({"client_id": app_id, "scope": SCOPE, **fields}).encode(),
                  headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urlopen(req, timeout=15) as response:
            result = json.load(response)
    except HTTPError as exc:
        if exc.code >= 500 or exc.code == 429:
            raise MailboxError("outlook_unavailable", "Microsoft sign-in is temporarily unavailable. Try again.") from None
        raise MailboxError("outlook_sign_in_failed", "Microsoft could not complete the sign-in. Start Outlook sign-in again.") from None
    except (URLError, OSError, ValueError):
        raise MailboxError("outlook_unavailable", "Could not reach Microsoft sign-in. Try again.") from None
    if not isinstance(result, dict) or not isinstance(result.get("access_token"), str) or not result["access_token"]:
        raise MailboxError("outlook_sign_in_failed", "Microsoft did not return a mailbox access token. Try signing in again.")
    return result


def complete(state: str, code: str) -> tuple[str, str, str]:
    with _lock:
        flow = _pending.pop(state, None)
    if flow is None or flow[0] <= time.monotonic():
        raise MailboxError("outlook_sign_in_expired", "That Outlook sign-in has expired. Start again.")
    _, username, verifier, redirect = flow
    result = _token(grant_type="authorization_code", code=code, code_verifier=verifier, redirect_uri=redirect)
    refresh = result.get("refresh_token")
    if not isinstance(refresh, str) or not refresh:
        raise MailboxError("outlook_sign_in_failed", "Microsoft did not grant ongoing mailbox access. Start sign-in again and accept the permissions.")
    return username, result["access_token"], refresh


def refresh_access(refresh: str) -> tuple[str, str]:
    result = _token(grant_type="refresh_token", refresh_token=refresh)
    rotated = result.get("refresh_token")
    return result["access_token"], rotated if isinstance(rotated, str) and rotated else refresh
