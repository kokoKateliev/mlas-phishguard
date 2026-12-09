import base64
import socket
from email.message import EmailMessage

from ml.email_links import MAX_LINKS, parse_email


def _eml(text=None, html=None, attach=False, subject="Hello") -> bytes:
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, "Sender <a@mail.example>", "b@mail.test"
    m.set_content(text or "no links here")
    if html:
        m.add_alternative(html, subtype="html")
    if attach:
        m.add_attachment(b"%PDF-1.4", maintype="application", subtype="pdf", filename="invoice.pdf")
    return bytes(m)


def test_links_from_text_and_html_with_anchor_text():
    e = parse_email(_eml("see http://a.example/x, and https://b.example/y).",
                         '<p><a href="http://c.test/login?a=1&amp;b=2">https://www.bank.example/</a> '
                         'or http://d.example/p?q=1&amp;r=2</p>', attach=True))
    got = {(lnk.url, lnk.source) for lnk in e.links}
    assert ("http://a.example/x", "text") in got and ("https://b.example/y", "text") in got
    assert ("http://c.test/login?a=1&b=2", "html_href") in got
    assert ("http://d.example/p?q=1&r=2", "text") in got
    assert not any("bank.example" in lnk.url for lnk in e.links)  # anchor text is not a link target
    assert next(lnk for lnk in e.links if lnk.source == "html_href").anchor_text == "https://www.bank.example/"
    assert e.attachments == [{"filename": "invoice.pdf", "content_type": "application/pdf"}]
    assert e.subject == "Hello" and e.has_html and e.has_text


def test_non_http_links_ignored_and_cap():
    e = parse_email(_eml(None, '<a href="mailto:x@y.example">m</a><a href="javascript:alert(1)">j</a>'))
    assert e.links == []
    many = " ".join(f"http://h{i}.example/" for i in range(MAX_LINKS + 5))
    e = parse_email(_eml(many))
    assert len(e.links) == MAX_LINKS and e.links_truncated


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def test_inbox_api_flags_and_reports_offline(api_client, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    raw = _eml("log in: http://login-verify-account.example/secure/confirm.php?id=1",
               '<a href="http://x.test/a">https://www.bank.example/</a><a href="http://bad host/">x</a>')
    r = api_client.post("/api/v1/inbox/scan", json={"configuration_id": "rf-full", "emails": [
        {"filename": "a.eml", "content_base64": _b64(raw)},
        {"filename": "plain.eml", "content_base64": _b64(_eml("nothing"))},
        {"filename": "junk.eml", "content_base64": "@@not base64@@"}]})
    assert r.status_code == 200, r.text
    a, plain, junk = r.json()["emails"]
    assert a["status"] == "ok" and a["links_total"] == 3 and a["links_scored"] == 2
    assert a["verdict"] in ("flagged", "not_flagged") and a["links_flagged"] == sum(
        lnk["predicted_class"] == "phishing" for lnk in a["links"])
    assert a["anchor_mismatches"] == 1
    assert any(lnk["status"] == "invalid" and lnk["reason"] for lnk in a["links"])
    assert plain["verdict"] == "no_links" and plain["max_score"] is None
    assert junk["verdict"] == "unreadable"
    assert "not that the email is safe" in r.json()["limitation"]


def test_inbox_api_errors(api_client):
    one = [{"filename": "a.eml", "content_base64": _b64(_eml())}]
    assert api_client.post("/api/v1/inbox/scan", json={"configuration_id": "nope", "emails": one}).status_code == 404
    assert api_client.post("/api/v1/inbox/scan", json={"configuration_id": "rf-full", "emails": []}).status_code == 422
    assert api_client.post("/api/v1/inbox/scan", json={"configuration_id": "rf-full", "emails": one * 21}).status_code == 422
    big = "A" * (13 * 1024 * 1024)
    r = api_client.post("/api/v1/inbox/scan", content=big, headers={"Content-Type": "application/json"})
    assert r.status_code == 413
