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
        self.fail_fetches = 0      # the next N body fetches drop the connection
        self.body_fetches = 0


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
            uids = [u for u in map(int, args[0].split(",")) if u in self.s.messages]
            if args[1] == "(UID RFC822.SIZE)":
                return "OK", [f"{u} (UID {u} RFC822.SIZE {len(self.s.messages[u])})".encode() for u in uids]
            assert "PEEK" in args[1]  # never marks messages as read
            self.s.body_fetches += 1
            if self.s.fail_fetches:
                self.s.fail_fetches -= 1
                raise OSError("connection reset")
            out = []
            for u in uids:
                raw = self.s.messages[u]
                if "HEADER" in args[1]:  # partial fetch: header, then the start of the body
                    head, _, body = raw.partition(b"\n\n")
                    out += [(f"{u} (UID {u} BODY[HEADER] {{{len(head) + 2}}}".encode(), head + b"\n\n"),
                            (f" BODY[TEXT]<0> {{{len(body)}}}".encode(), body[:200]), b")"]
                else:
                    out += [(f"{u} (UID {u} BODY[] {{{len(raw)}}}".encode(), raw), b")"]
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
    for _ in range(600):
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
    # link counters: every link in the checked emails, and the suspicious ones among them
    assert j["links_total"] >= j["links_flagged"] == sum(a["links_flagged"] for a in alerts)
    assert j["links_total"] > 0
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
    # every new email, flagged or not, is listed for the browser extension
    recent = api_client.get("/api/v1/mailbox/recent").json()
    assert [e["uid"] for e in recent["emails"]] == [4, 5] and recent["latest_seq"] == recent["emails"][-1]["seq"]
    assert [e["subject"] for e in recent["emails"]] == ["new phish", "new safe"]
    later = api_client.get("/api/v1/mailbox/recent", params={"after_seq": recent["latest_seq"]}).json()
    assert later["emails"] == [] and later["instance"] == recent["instance"]
    # the server renumbers the folder: the monitor restarts from the new end instead of re-alerting
    server.uidvalidity = b"43"
    assert m.check_new_mail(model) == 0
    assert api_client.delete("/api/v1/mailbox/monitor").json()["running"] is False
    assert api_client.post("/api/v1/mailbox/monitor", json={"configuration_id": "lr-full", "interval_seconds": 5}).status_code == 422


def test_alert_detail_keeps_the_link_and_each_models_saved_verdict(api_client, fake):
    models = api_client.get("/api/v1/models").json()["models"]
    expected_models = {model["configuration_id"] for model in models if model["available"] and not model["mock"]}
    assert {"lr-full", "rf-full"} <= expected_models
    row = {"uid": 12, "verdict": "flagged", "links_flagged": 1,
           "flagged_links": [{"url": "https://example.test/receipt", "anchor_mismatch": False}]}
    mb.mailbox._commit([row], mb.mailbox._model("rf-full"), "monitor")

    [summary] = api_client.get("/api/v1/mailbox/alerts").json()["alerts"]
    assert summary["flagged_links"][0]["diagnostics"] == []
    assert "diagnostics" not in row["flagged_links"][0]
    detail = api_client.get(f"/api/v1/mailbox/alerts/{summary['id']}")
    assert detail.status_code == 200
    [link] = detail.json()["flagged_links"]
    assert link["url"] == row["flagged_links"][0]["url"]
    assert {result["configuration_id"] for result in link["diagnostics"]} == expected_models
    assert all(result["flagged"] == (result["score"] >= result["threshold"]) for result in link["diagnostics"])

    api_client.delete("/api/v1/mailbox/alerts")
    assert api_client.get(f"/api/v1/mailbox/alerts/{summary['id']}").status_code == 404


def test_password_missing_after_restart_without_keyring(api_client, fake):
    api_client.put("/api/v1/mailbox", json=CFG)
    mb.mailbox.secrets._memory.clear()  # what a restart does when no OS keyring is available
    r = api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full"})
    assert r.status_code == 409 and r.json()["code"] == "password_missing"


def test_scan_reconnects_batches_and_reads_large_mail_partly(api_client, fake, monkeypatch):
    server, _ = fake
    monkeypatch.setattr(mb, "_sleep", lambda *a: None)
    monkeypatch.setattr(mb, "BATCH", 2)
    monkeypatch.setattr(mb, "LARGE_BYTES", 600)
    big = _msg("big phish", PHISH + "\n" + "x" * 2000)
    for u in range(4, 40):
        server.messages[u] = big if u % 10 == 0 else _msg(f"m{u}", SAFE)
    api_client.put("/api/v1/mailbox", json=CFG)
    logins = server.logins
    server.fail_fetches = 2  # two dropped connections in a row
    api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full"})
    j = _wait_job(api_client)
    assert j["status"] == "complete" and j["done"] == j["total"] == 39 and j["unreadable"] == 0
    assert j["reconnects"] == 2 and server.logins >= logins + 3
    big_uids = {10, 20, 30}
    assert big_uids <= {u for u in server.messages}  # the large messages were scored from their partial fetch
    assert j["no_links"] == 1


def test_failed_scan_can_resume(api_client, fake, monkeypatch):
    server, _ = fake
    monkeypatch.setattr(mb, "_sleep", lambda *a: None)
    monkeypatch.setattr(mb, "BATCH", 1)
    api_client.put("/api/v1/mailbox", json=CFG)
    server.fail_fetches = 1
    monkeypatch.setattr(mb, "RETRIES", 0)
    # with no retries left, the single message is counted unreadable but the scan carries on
    api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full"})
    j = _wait_job(api_client)
    assert j["status"] == "complete" and j["unreadable"] == 1 and j["done"] == 3
    # a lost sign-in mid-scan fails the job; resume continues after the last message
    real_open = mb.mailbox._open
    calls = {"n": 0}

    def flaky_open():
        calls["n"] += 1
        if calls["n"] == 2:
            raise MailboxError("connect_failed", "down")
        return real_open()
    monkeypatch.setattr(mb.mailbox, "_open", flaky_open)
    server.fail_fetches = 0
    for u in range(4, 8):
        server.messages[u] = _msg(f"m{u}", SAFE)
    real_score = mb.mailbox._score

    def score_then_drop(uid, raw, model):  # drop the connection after the first email, whatever the thread timing
        server.fail_fetches = 1
        monkeypatch.setattr(mb.mailbox, "_score", real_score)
        return real_score(uid, raw, model)
    monkeypatch.setattr(mb.mailbox, "_score", score_then_drop)
    api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full"})
    j = _wait_job(api_client)
    assert j["status"] == "failed" and 0 < j["done"] < 7
    done = j["done"]
    r = api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full", "resume": True})
    assert r.json()["resumed"] is True
    j = _wait_job(api_client)
    assert j["status"] == "complete" and j["done"] == j["total"] == 7 and done < 7


def test_cancel_stops_between_emails_and_while_backing_off(api_client, fake, monkeypatch):
    server, _ = fake
    for u in range(4, 40):
        server.messages[u] = _msg(f"m{u}", SAFE)
    api_client.put("/api/v1/mailbox", json=CFG)
    real_score = mb.mailbox._score
    seen = []

    def score_then_cancel(uid, raw, model):
        seen.append(uid)
        if len(seen) == 2:
            mb.mailbox.cancel_job()
            assert mb.mailbox.job()["cancel_requested"] is True
        return real_score(uid, raw, model)
    monkeypatch.setattr(mb.mailbox, "_score", score_then_cancel)
    api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full"})  # one batch of 25
    j = _wait_job(api_client)
    assert j["status"] == "cancelled" and j["done"] == 2 and j["total"] == 39
    # a cancel during a reconnect back-off ends the wait at once
    monkeypatch.setattr(mb.mailbox, "_score", real_score)
    monkeypatch.setattr(mb, "RETRIES", 4)
    waits = []

    def slow_backoff(seconds, stop=None):
        waits.append(seconds)
        mb.mailbox.cancel_job()
    monkeypatch.setattr(mb, "_sleep", slow_backoff)
    server.fail_fetches = 10
    api_client.post("/api/v1/mailbox/scan", json={"configuration_id": "rf-full"})
    j = _wait_job(api_client)
    assert j["status"] == "cancelled" and len(waits) == 1 and j["unreadable"] == 0
