"""Reasons for flagged emails: SHAP link reasons (ml.explain) and email warning signs (ml.email_rules)."""

import base64
import socket
from email.message import EmailMessage

import numpy as np
import pytest

from ml.email_links import parse_email
from ml.email_rules import auth_failures, check, lookalike, urgent_phrases
from ml.explain import sentence, shap_values, top_reasons
from ml.parse import parse_url


def _eml(text, subject="Hello", sender="Bank <alerts@bank.example>", auth=None) -> bytes:
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, sender, "me@mail.test"
    if auth:
        m["Authentication-Results"] = auth
    m.set_content(text)
    return bytes(m)


# ---------------------------------------------------------------- SHAP values

URLS = ["http://secure-login.paypa1-verify.example/account/verify.php?session=1", "https://www.wikipedia.org/wiki/Email",
        "http://192.0.2.7/webscr/login.php?cmd=_login-run", "https://docs.python.org/3/library/email.html", "http://a.b.c.example/"]


def _rows():
    from ml.features import extract

    urls = [parse_url(u) for u in URLS]
    return urls, [extract(u) for u in urls]


@pytest.mark.parametrize("family", ["rf", "lr"])
def test_shap_values_add_up_to_the_score(trained, family):
    import joblib

    from ml.scoring import load_manifest

    art = trained["cfg"]["paths"]["artifacts_dir"]
    cid = f"{family}-full"
    m = load_manifest(f"{art}/models", cid)
    est = joblib.load(f"{art}/models/{cid}/{m['model_file']}")
    urls, rows = _rows()
    X = np.array([[r[n] for n in m["feature_order"]] for r in rows])
    for url, row, x in zip(urls, rows, X, strict=True):
        contrib = shap_values(est, m["feature_order"], row)
        total = sum(contrib.values())
        if family == "rf":  # TreeSHAP: score = average training score + sum of contributions
            base = np.mean([t.tree_.value[0][0][1] / t.tree_.value[0][0].sum() for t in est.estimators_])
            assert est.predict_proba(x.reshape(1, -1))[0, 1] == pytest.approx(base + total, abs=1e-6)
        else:  # linear SHAP in log-odds: decision function = intercept + sum of contributions
            assert est.decision_function(x.reshape(1, -1))[0] == pytest.approx(est.steps[-1][1].intercept_[0] + total, abs=1e-6)
        reasons = top_reasons(contrib, row, url)
        assert len(reasons) <= 3 and all(r.weight > 0 and r.text for r in reasons)
        assert [r.weight for r in reasons] == sorted((r.weight for r in reasons), reverse=True)


def test_sentences_state_the_url_fact():
    u = parse_url("http://secure-login.paypa1-verify.example/account/verify.php?session=1")
    from ml.features import extract

    f = extract(u)
    assert sentence("host_hyphens", f["host_hyphens"], u) == "The domain name contains 2 hyphens."
    assert sentence("path_has_file_ext", 1, u).startswith("The path ends in a file or script name")
    assert sentence("path_keywords", f["path_keywords"], u) == "The path (after the domain) contains account or sign-in words: account, verify."
    assert sentence("host_is_ip", 0, u) is None  # absent facts are not reasons
    assert sentence("host_popularity_log_rank", 7.0, u).startswith("The domain is not on the list")
    assert sentence("host_subdomain_depth", 1, u) == "There is 1 subdomain level in front of the real domain."


def test_top_reasons_skip_features_that_lowered_the_score():
    u = parse_url("http://192.0.2.1/login")
    from ml.features import extract

    row = extract(u)
    out = top_reasons({"host_is_ip": 0.2, "path_len": -0.3, "host_hyphens": 0.1, "path_keywords": 0.05}, row, u)
    assert [r.feature for r in out] == ["host_is_ip", "path_keywords"]  # 0 hyphens is not stated; negatives are dropped


# ---------------------------------------------------------------- warning signs

def test_lookalike_domains():
    assert lookalike("paypa1.com") == "paypal.com"
    assert lookalike("rnicrosoft.com") == "microsoft.com"
    assert lookalike("paypal-secure-login.com") == "paypal.com"
    assert lookalike("www.paypal.com.account-check.xyz") == "paypal.com"
    assert lookalike("amazom.com") == "amazon.com"
    for ok in ("paypal.com", "www.paypal.com", "email.microsoft.com", "amazon.co.uk", "s3.amazonaws.com", "pineapple.com",
               "news.example", "ua.pt", "github.io"):
        assert lookalike(ok) is None, ok
    assert lookalike("192.0.2.1", is_ip=True) is None


def test_auth_failures_and_urgent_wording():
    assert auth_failures("mx.google.com; spf=softfail smtp.mailfrom=x; dkim=fail header.d=x; dmarc=fail (p=NONE)") == ["spf", "dkim", "dmarc"]
    assert auth_failures("mx.google.com; spf=pass; dkim=pass header.d=bank.example") == []
    assert urgent_phrases("URGENT: Verify your account within 24 hours or it will be suspended") == [
        "urgent", "verify your account", "within 24 hours"]
    assert urgent_phrases("Your weekly newsletter") == []


def test_rules_report_mismatch_shortener_and_anchor():
    links = [{"host": "login.bank-check.example", "is_ip": False, "flagged": True, "assessed": True,
              "anchor_mismatch": True, "anchor_host": "bank.example"},
             {"host": "bit.ly", "is_ip": False, "flagged": False, "assessed": True, "anchor_mismatch": False, "anchor_host": None}]
    hits = {h.key: h.text for h in check(subject="Hi", text="", from_domain="bank.example", auth_failed=[], links=links)}
    assert hits["sender_mismatch"] == "The flagged link goes to bank-check.example, not to the sender's domain (bank.example)."
    assert "bit.ly" in hits["shortener"]
    assert hits["anchor_mismatch"] == "A link's text shows bank.example but the link goes to login.bank-check.example."
    assert "urgent_wording" not in hits and "auth_fail" not in hits
    # a flagged link on the sender's own domain is not a mismatch
    same = [{**links[0], "host": "login.bank.example", "anchor_mismatch": False}]
    assert not check(subject=None, text="", from_domain="bank.example", auth_failed=[], links=same)


def test_parse_email_keeps_auth_failures_and_text_locally():
    e = parse_email(_eml("Please verify your account now.", auth="mx.example; spf=fail smtp.mailfrom=bank.example; dmarc=fail"))
    assert e.auth_failed == ["spf", "dmarc"] and "verify your account" in e.text


# ---------------------------------------------------------------- Inbox API

def test_inbox_scan_returns_reasons_offline(api_client, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    raw = _eml("URGENT: verify your account within 24 hours: "
               "http://secure-login.paypa1-verify.example/account/update/verify.php?session=8f7a6c5d4e3b2a1&user=me "
               "http://192.0.2.7/webscr/login.php?cmd=_login-run",
               subject="Account suspended", auth="mx.example; spf=fail smtp.mailfrom=bank.example")
    body = api_client.post("/api/v1/inbox/scan", json={"configuration_id": "rf-full", "emails": [
        {"filename": "a.eml", "content_base64": base64.b64encode(raw).decode()}]}).json()
    e = body["emails"][0]
    rules = {r["key"] for r in e["reasons"] if r["source"] == "rule"}
    assert {"auth_fail", "lookalike", "urgent_wording"} <= rules
    flagged = [lnk for lnk in e["links"] if lnk["predicted_class"] == "phishing"]
    for lnk in e["links"]:
        if lnk["predicted_class"] == "phishing":
            assert lnk["reasons"] and all(r["source"] == "model" and r["weight"] > 0 for r in lnk["reasons"])
        else:
            assert lnk["reasons"] == []
    if flagged:
        assert e["verdict"] == "flagged"
        assert e["reasons"][:len(flagged[0]["reasons"])] == flagged[0]["reasons"]  # the top link's reasons lead
        assert "sender_mismatch" in rules


def test_served_forests_score_single_threaded(api_client):
    from backend.app import models

    rf = models.registry.get("rf-full")
    assert rf.estimator.n_jobs == 1  # parallel predict leaves the warning filters empty (sklearn delayed warning)
