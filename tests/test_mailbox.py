"""Mailbox (IMAP) features against an in-memory fake server. No network is used."""
import socket
import time
from email.message import EmailMessage

import pytest

from backend.app import mailbox as mb
from backend.app.mailbox import MailboxError

PASSWORD = "app-pass-1234"


def _msg(subject: str, body: str) -> bytes:
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, "x@mail.example", "me@mail.test"
    m.set_content(body)
    return bytes(m)


PHISH = "Confirm now: http://login-verify-account.example/secure/update/confirm.php?id=7&session=9f8e7d6c5b"
SAFE = "Notes: https://docs.example/guide"


class FakeServer:
    def __init__(self):
        self.messages = {1: _msg("phish", PHISH), 2: _msg("hello", SAFE), 3: _msg("nolinks", "hi")}
        self.uidvalidity = b"42"
        self.flags_changed = False
        self.logins = 0


class FakeConn:
    def __init__(self, server: FakeServer):
        self.s = server
        self.readonly = None

    def select(self, folder, readonly=False):
        self.readonly = readonly
        return ("OK", [b"3"]) if folder == '"INBOX"' else ("NO", [b"no"])

    def response(self, code):
        return ("OK", [self.s.uidvalidity]) if code == "UIDVALIDITY" else ("OK", [None])

    def uid(self, cmd, *args):
        assert self.readonly is True
        if cmd == "SEARCH":
            crit = args[-1]
            uids = sorted(self.s.messages)
            if crit.startswith("UID "):
                lo = int(crit.split()[1].split(":")[0])
                uids = [u for u in uids if u >= lo] or uids[-1:]  # like real servers, n:* returns the last message
            return "OK", [" ".join(map(str, uids)).encode()]
        if cmd == "FETCH":
            assert "PEEK" in args[1]  # never marks messages as read
            out = []
            for u in map(int, args[0].split(",")):
                if u in self.s.messages:
                    out += [(f"{u} (UID {u} BODY[] {{{len(self.s.messages[u])}}}".encode(), self.s.messages[u]), b")"]
            return "OK", out
        raise AssertionError(cmd)

    def logout(self):
        return "BYE", []


@pytest.fixture()
def fake(api_client, tmp_path, monkeypatch):
    server = FakeServer()

    def connect(settings, password):
        if password != PASSWORD:
            raise MailboxError("login_failed", "refused")
        conn = FakeConn(server)
        typ, _ = conn.select(mb._quote(settings["folder"]), readonly=True)
        if typ != "OK":
            raise MailboxError("folder_not_found", "no folder")
        server.logins += 1
        return conn

    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setenv("PHISHGUARD_MAILBOX_DIR", str(tmp_path))
    monkeypatch.setenv("PHISHGUARD_NO_KEYRING", "1")
    monkeypatch.setattr(mb.mailbox, "connect", connect)
    mb.mailbox.secrets._memory.clear()
    mb.mailbox._job = None
    yield server, tmp_path
    mb.mailbox.stop_monitor()


CFG = {"host": "imap.mail.example", "port": 993, "username": "me@mail.test", "password": PASSWORD, "folder": "INBOX"}


def _wait_job(client):
    for _ in range(100):
        j = client.get("/api/v1/mailbox").json()["job"]
        if j and j["status"] != "running":
            return j
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def test_configure_never_returns_or_writes_the_password(api_client, fake):
    _, tmp = fake
    assert api_client.get("/api/v1/mailbox").json()["configured"] is False
    r = api_client.put("/api/v1/mailbox", json={**CFG, "password": "wrong"})
    assert r.status_code == 422 and r.json()["code"] == "login_failed"
    assert api_client.put("/api/v1/mailbox", json={**CFG, "folder": "Nope"}).status_code == 422
    r = api_client.put("/api/v1/mailbox", json=CFG)
    assert r.status_code == 200 and r.json()["messages"] == 3 and r.json()["password_storage"] == "memory"
    assert PASSWORD not in r.text and PASSWORD not in api_client.get("/api/v1/mailbox").text
    assert all(PASSWORD not in p.read_text() for p in tmp.iterdir())
    st = api_client.get("/api/v1/mailbox").json()
    assert st["configured"] and st["password_stored"] and st["username"] == CFG["username"]
    assert api_client.delete("/api/v1/mailbox").json()["configured"] is False
    assert api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full"}).status_code == 409


def test_full_scan_flags_and_alerts(api_client, fake):
    api_client.put("/api/v1/mailbox", json=CFG)
    assert api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "nope"}).status_code == 404
    r = api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full"})
    assert r.status_code == 200 and r.json()["total"] == 3
    j = _wait_job(api_client)
    assert j["status"] == "complete" and j["done"] == 3
    assert j["no_links"] == 1 and j["flagged"] + j["not_flagged"] == 2
    alerts = api_client.get("/api/v1/mailbox/alerts").json()["alerts"]
    assert len(alerts) == j["flagged"] and all(a["source"] == "full_scan" for a in alerts)
    # a second scan does not duplicate alerts
    api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full", "limit": 3})
    _wait_job(api_client)
    assert len(api_client.get("/api/v1/mailbox/alerts").json()["alerts"]) == j["flagged"]
    assert api_client.get("/api/v1/mailbox/alerts", params={"after_id": 10_000}).json()["alerts"] == []


def test_monitor_only_scores_new_mail(api_client, fake):
    server, _ = fake
    api_client.put("/api/v1/mailbox", json=CFG)
    m = mb.mailbox
    model = m._model("lr-full")
    # starting the monitor marks the current end of the folder; existing mail is not re-scanned
    r = api_client.post("/api/v1/mailbox/monitor", json={"configuration_id": "lr-full", "interval_seconds": 3600})
    assert r.status_code == 200 and r.json()["running"] is True
    assert m.check_new_mail(model) == 0
    server.messages[4] = _msg("new phish", PHISH)
    server.messages[5] = _msg("new safe", SAFE)
    assert m.check_new_mail(model) == 2
    assert m.check_new_mail(model) == 0
    alerts = m.alerts()
    assert {a["uid"] for a in alerts} <= {4, 5} and all(a["source"] == "monitor" for a in alerts)
    # the server renumbers the folder: the monitor restarts from the new end instead of re-alerting
    server.uidvalidity = b"43"
    assert m.check_new_mail(model) == 0
    assert api_client.delete("/api/v1/mailbox/monitor").json()["running"] is False
    assert api_client.post("/api/v1/mailbox/monitor", json={"configuration_id": "lr-full", "interval_seconds": 5}).status_code == 422


def test_password_missing_after_restart_without_keyring(api_client, fake):
    api_client.put("/api/v1/mailbox", json=CFG)
    mb.mailbox.secrets._memory.clear()  # what a restart does when no OS keyring is available
    r = api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full"})
    assert r.status_code == 409 and r.json()["code"] == "password_missing"
