"""Outlook sign-in and reconnection with Microsoft and IMAP replaced by fakes."""

import base64
import hashlib
import ssl
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient

from backend.app import mailbox as mb
from backend.app import main as api
from backend.app import outlook


def test_outlook_connect_refresh_and_disconnect(monkeypatch, tmp_path):
    monkeypatch.setenv("PHISHGUARD_OUTLOOK_CLIENT_ID", "test-client")
    monkeypatch.setenv("PHISHGUARD_NO_KEYRING", "1")
    monkeypatch.setenv("PHISHGUARD_IMAP_PASSWORD", "unrelated-app-password")
    monkeypatch.setenv("PHISHGUARD_MAILBOX_DIR", str(tmp_path))
    monkeypatch.setattr(api, "FRONTEND_ORIGIN", "http://localhost:3000")
    mailbox = mb.Mailbox()
    monkeypatch.setattr(api, "mailbox", mailbox)
    exchanges = []

    def token(**fields):
        exchanges.append(fields)
        if fields["grant_type"] == "authorization_code":
            return {"access_token": "test-access", "refresh_token": "test-refresh"}
        return {"access_token": "fresh-access", "refresh_token": "rotated-refresh"}

    class Connection:
        def uid(self, *_):
            return "OK", [b"1 2"]

        def logout(self):
            pass

    logins = []

    def connect(settings, credential):
        assert settings["host"] == outlook.HOST
        assert settings["username"] == "reader@outlook.com"
        assert settings["auth"] == "outlook"
        logins.append(credential)
        return Connection()

    monkeypatch.setattr(outlook, "_token", token)
    mailbox.connect = connect
    client = TestClient(api.app)
    start = client.post("/api/v1/mailbox/outlook/start", json={"username": "reader@outlook.com"})
    assert start.is_success
    launch = start.json()
    params = parse_qs(urlsplit(launch["authorize_url"]).query)
    assert params["redirect_uri"] == ["http://localhost:3000/inbox"]
    assert params["state"] == [launch["state"]]
    assert params["code_challenge_method"] == ["S256"]
    assert "offline_access" in params["scope"][0]

    complete = "/api/v1/mailbox/outlook/complete"
    assert client.post(complete, json={"state": "unrecognized", "code": "test-code"}).status_code == 422
    assert exchanges == []
    callback = {"state": launch["state"], "code": "test-code"}
    response = client.post(complete, json=callback)
    assert response.is_success
    verifier = exchanges[0]["code_verifier"]
    assert params["code_challenge"] == [base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")]
    assert response.json()["messages"] == 2
    assert response.json()["status"]["password_storage"] == "memory"
    assert response.json()["status"]["auth"] == "outlook"
    assert "test-access" not in response.text and "test-refresh" not in response.text
    assert "test-refresh" not in (tmp_path / "settings.json").read_text()
    assert client.post(complete, json=callback).status_code == 422
    assert len(exchanges) == 1

    mailbox._open()
    assert logins == ["test-access", "fresh-access"]
    assert exchanges[1] == {"grant_type": "refresh_token", "refresh_token": "test-refresh"}
    assert mailbox.outlook_secrets.get("reader@outlook.com") == "rotated-refresh"
    assert client.delete("/api/v1/mailbox").json()["configured"] is False
    assert mailbox.outlook_secrets.get("reader@outlook.com") is None


def test_outlook_imap_uses_verified_tls_and_read_only_xoauth2(monkeypatch):
    # This unit test has no socket and does not need to read the platform's trust store.
    monkeypatch.setattr(mb.ssl, "create_default_context", lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))

    class Connection:
        sock = None

        def authenticate(self, method, respond):
            assert method == "XOAUTH2"
            assert respond(b"") == b"user=reader@outlook.com\x01auth=Bearer fake-access\x01\x01"
            assert respond(b"any further challenge") is None

        def select(self, folder, readonly):
            assert folder == '"INBOX"'
            assert readonly is True
            return "OK", [b"0"]

    def connect(host, port, *, ssl_context, timeout):
        assert (host, port) == (outlook.HOST, 993)
        assert ssl_context.check_hostname
        assert timeout > 0
        return Connection()

    monkeypatch.setattr(mb.imaplib, "IMAP4_SSL", connect)
    assert isinstance(mb._connect({"username": "reader@outlook.com", "auth": "outlook"}, "fake-access"), Connection)
