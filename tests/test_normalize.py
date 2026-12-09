from ml.features import extract
from ml.normalize import normalize
from ml.parse import parse_url


def n(u):
    return normalize(parse_url(u), "norm-1")


def test_unreserved_decoded_once_reserved_kept():
    u = n("https://a.example/%61ccount//login/?q=%7Euser%2Fx%252F")
    assert u.path == "/account/login"
    assert u.query == "q=~user%2Fx%252F"  # %2F reserved stays, %25 (percent) stays: no double decoding


def test_path_case_preserved_and_root_kept():
    assert n("https://a.example/Login/").path == "/Login"
    assert n("https://a.example/").path == "/"


def test_equivalent_urls_get_equal_features():
    assert extract(n("https://a.example/%6Cogin")) == extract(n("https://a.example/login"))


def test_none_is_identity():
    u = parse_url("https://a.example/%61")
    assert normalize(u, "none") is u
