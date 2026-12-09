"""Feature extraction and schema contract checks."""

import pytest

from ml.features import FEATURE_NAMES, FEATURE_SETS, FEATURE_TAGS, extract, schema
from ml.parse import URLRejected, parse_url

HOST_COLS = [n for n in FEATURE_NAMES if FEATURE_TAGS[n][0] == "host"]
PATH_COLS = [n for n in FEATURE_NAMES if FEATURE_TAGS[n][0] == "path"]
QUERY_COLS = [n for n in FEATURE_NAMES if FEATURE_TAGS[n][0] == "query"]


def f(url):
    return extract(parse_url(url))


def test_path_or_query_change_leaves_host_features_fixed():
    base = f("https://login.example.com/a?x=1")
    new_path = f("https://login.example.com/secure/verify-account.php?x=1")
    new_query = f("https://login.example.com/a?session=deadbeef&next=http%3A%2F%2Fevil.test")
    assert all(base[c] == new_path[c] for c in HOST_COLS)
    assert all(base[c] == new_query[c] for c in HOST_COLS)
    assert any(base[c] != new_path[c] for c in PATH_COLS)
    assert all(base[c] == new_path[c] for c in QUERY_COLS)
    assert any(base[c] != new_query[c] for c in QUERY_COLS)
    assert all(base[c] == new_query[c] for c in PATH_COLS)


def test_prefix_normalization_scheme_and_www_do_not_matter():
    assert f("https://www.example.com/login") == f("http://example.com/login")


def test_empty_components_are_zero():
    v = f("http://example.com")
    for c in PATH_COLS + QUERY_COLS:
        assert v[c] == 0, c
    assert set(v) == set(FEATURE_NAMES)


def test_known_values():
    v = f("http://sub.login-page.example.co.uk/a/b/c.php?user=1&token=abc")
    assert v["host_labels"] == 5
    assert v["host_subdomain_depth"] == 2
    assert v["host_hyphens"] == 1
    assert v["path_depth"] == 3 and v["path_has_file_ext"] == 1
    assert v["query_params"] == 2 and v["query_max_value_len"] == 3
    assert v["host_keywords"] == 1  # "login"
    assert v["host_entropy"] > 0


def test_ip_host():
    v = f("http://192.0.2.1/x")
    assert v["host_is_ip"] == 1
    assert v["host_labels"] == 0


def test_malformed_input_is_rejected_before_features():
    with pytest.raises(URLRejected):
        f("https://user:pw@example.com/")


def test_feature_sets_and_schema():
    assert len(FEATURE_SETS["full"]) == len(FEATURE_NAMES) == len(set(FEATURE_NAMES))
    assert all(FEATURE_TAGS[n][0] == "host" for n in FEATURE_SETS["host_only"])
    assert not any(FEATURE_TAGS[n][1] == "keywords" for n in FEATURE_SETS["no_keywords"])
    assert schema()["version"] == "fs-1"
