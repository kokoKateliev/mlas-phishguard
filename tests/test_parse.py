import pytest

from ml import parse as P
from ml.parse import URLRejected, parse_url


def test_components_are_separated():
    u = parse_url("https://Login.Example.COM:8443/a/B.php?x=1&y=2#frag")
    assert (u.scheme, u.host, u.port, u.path, u.query) == ("https", "login.example.com", 8443, "/a/B.php", "x=1&y=2")
    assert u.has_fragment
    assert not u.is_ip
    assert not u.scheme_inferred


def test_canonical_key_is_conservative():
    a = parse_url("HTTPS://WWW.Example.com:443/Path?q=A")
    b = parse_url("https://www.example.com./Path?q=A#x")
    assert a.canonical == b.canonical == "https://www.example.com/Path?q=A"
    # path case and percent-encoding are kept
    assert parse_url("https://example.com/path").canonical != parse_url("https://example.com/PATH").canonical
    assert parse_url("https://example.com/a%2Fb").canonical != parse_url("https://example.com/a/b").canonical


def test_empty_path_and_query():
    u = parse_url("http://example.com")
    assert u.path == ""
    assert u.query == ""
    assert u.canonical == "http://example.com/"


@pytest.mark.parametrize("url,reason", [
    ("", P.EMPTY),
    ("   ", P.EMPTY),
    ("example.com/login", P.MISSING_SCHEME),
    ("ftp://example.com/", P.UNSUPPORTED_SCHEME),
    ("javascript:alert(1)", P.UNSUPPORTED_SCHEME),
    ("https://user:pass@example.com/", P.CREDENTIALS),
    ("https://example.com:99999/", P.INVALID_PORT),
    ("https://example.com:0/", P.INVALID_PORT),
    ("https://example.com:/", P.INVALID_PORT),
    ("https://exa mple.com/", P.WHITESPACE),
    ("https://example.com/\x00", P.CONTROL_CHARS),
    ("https:///path", P.MISSING_HOST),
    ("https://-bad-.com/", P.INVALID_HOST),
    ("https://exa$mple.com/", P.INVALID_HOST),
    ("https://example.com/" + "a" * 5000, P.TOO_LONG),
])
def test_rejections(url, reason):
    with pytest.raises(URLRejected) as exc:
        parse_url(url)
    assert exc.value.reason == reason


def test_missing_scheme_policy_infers_http():
    u = parse_url("www.example.com/x", missing_scheme="infer_http")
    assert u.scheme == "http"
    assert u.scheme_inferred
    assert u.host == "www.example.com"


@pytest.mark.parametrize("host,canonical", [
    ("192.0.2.1", "192.0.2.1"),
    ("3221225985", "192.0.2.1"),
    ("0xC0000201", "192.0.2.1"),
    ("0300.0.2.1", "192.0.2.1"),
    ("192.0.513", "192.0.2.1"),
    ("[::ffff:192.0.2.1]", "192.0.2.1"),
    ("[2001:DB8::1]", "[2001:db8::1]"),
])
def test_ip_literals_are_canonicalized(host, canonical):
    u = parse_url(f"http://{host}/login")
    assert u.is_ip
    assert u.host == canonical


def test_idn_host_is_punycoded():
    u = parse_url("https://bücher.example/")
    assert u.host == "xn--bcher-kva.example"


def test_prefix_normalization_ignores_scheme_and_leading_www():
    a = parse_url("https://www.example.com/login?x=1")
    b = parse_url("http://example.com/login?x=1")
    assert a.canonical != b.canonical
    assert a.normalized_key == b.normalized_key == "example.com/login?x=1"
    assert parse_url("https://www2.example.com/").normalized_key == "www2.example.com/"
    assert parse_url("https://www.com/").normalized_key == "www.com/"  # never strip down to a bare TLD
    assert parse_url("https://example.com:8443").normalized_key == "example.com:8443/"
