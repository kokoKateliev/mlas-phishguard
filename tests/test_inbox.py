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


# ---------------------------------------------------------------- email policy

def test_policy_unwraps_redirects_and_skips_tracking():
    from ml.email_policy import decide
    from ml.parse import parse_url

    g = decide(parse_url("https://www.google.com/url?q=https://docs.example/a%3Fx%3D1&sa=D"), set())
    assert g.kind == "unwrapped" and g.target.host == "docs.example" and g.destination.startswith("https://docs.example/a")
    s = decide(parse_url("https://eur02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fnews.example%2Fp&data=x"), set())
    assert s.kind == "unwrapped" and s.target.host == "news.example"
    t = decide(parse_url("https://u123.ct.sendgrid.net/ls/click?upn=abcDEF123"), set())
    assert t.kind == "tracking" and t.target is None and t.provider == "SendGrid"
    # a redirect to a tracking link is still not assessed
    w = decide(parse_url("https://www.google.com/url?q=https://x.list-manage.com/track/click?u=1"), set())
    assert w.kind == "tracking"
    assert decide(parse_url("https://mail.ua.pt/x"), {"ua.pt"}).kind == "trusted"
    assert decide(parse_url("https://ua.pt.evil.example/x"), {"ua.pt"}).kind == "scored"  # look-alikes are still checked
    assert decide(parse_url("https://www.google.com/search?q=x"), set()).kind == "scored"
    assert decide(parse_url("https://www.google.com/url?q=javascript:alert(1)"), set()).kind == "scored"


def test_inbox_reports_policy_and_raw(api_client, tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_MAILBOX_DIR", str(tmp_path))
    raw = _eml("track: https://u1.ct.sendgrid.net/ls/click?upn=" + "Ab9_" * 60 + "\n"
               "go: https://www.google.com/url?q=https://docs.example/guide&sa=D\n"
               "bank: https://login.trusted.example/x")
    assert api_client.put("/api/v1/inbox/trusted", json={"domains": ["https://www.Trusted.example/", "bad domain", "trusted.example"]}
                          ).json()["domains"] == ["trusted.example"]
    r = api_client.post("/api/v1/inbox/scan", json={"configuration_id": "rf-full", "emails": [{"filename": "a.eml", "content_base64": _b64(raw)}]})
    body = r.json()
    e = body["emails"][0]
    kinds = {lnk["policy"] for lnk in e["links"]}
    assert kinds == {"tracking", "unwrapped", "trusted"}
    assert e["links_not_assessed"] == 2 and e["links_scored"] == 1
    assert all(lnk["raw_score"] is not None for lnk in e["links"])
    assert body["policy"] == "email-2" and body["threshold"] >= body["threshold_raw"]
    assert api_client.get("/api/v1/inbox/trusted").json()["domains"] == ["trusted.example"]


def test_opaque_tokens_and_verified_sender_use_host_only():
    from ml.email_links import parse_email
    from ml.email_policy import decide, opaque_token
    from ml.parse import parse_url

    tok = "https://shop.example/e/" + "aB3_" * 15
    assert opaque_token(parse_url(tok)) and not opaque_token(parse_url("https://shop.example/blog/how-to-choose-shoes"))
    d = decide(parse_url(tok), set())
    assert d.kind == "host_only" and d.host_only
    assert decide(parse_url("https://news.shop.example/a/b"), set(), "shop.example").kind == "host_only"
    assert decide(parse_url("https://other.example/a/b"), set(), "shop.example").kind == "scored"

    m = EmailMessage()
    m["Authentication-Results"] = "mx.google.com; dkim=pass header.i=@shop.example header.s=s1; spf=pass"
    m["Authentication-Results"] = "forged; dkim=pass header.i=@evil.example"
    m["From"], m["Subject"] = "Shop <news@mail.shop.example>", "hi"
    m.set_content("x")
    e = parse_email(bytes(m))
    assert e.verified_sender_domain == "shop.example" and e.dkim_pass_domains == {"shop.example"}
    m2 = EmailMessage()
    m2["Authentication-Results"] = "mx.google.com; dkim=pass header.i=@other.example"
    m2["From"] = "x@shop.example"
    m2.set_content("x")
    assert parse_email(bytes(m2)).verified_sender_domain is None  # DKIM domain does not match From


def test_hosting_domains_are_scored_not_skipped():
    # websites hosted on these can be phishing, so they must not be skipped as tracking links
    from ml.email_policy import decide
    from ml.parse import parse_url

    for u in ("https://page.hs-sites.com/login/verify", "https://x.mailgun.org/secure/signin"):
        d = decide(parse_url(u), set())
        assert d.kind == "scored" and d.target is not None
