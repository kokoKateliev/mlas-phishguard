"""Shared lexical feature extractor (schema fs-1).

Both training scripts and the FastAPI backend import `extract` from here so
inference and training features stay identical.

Notes:
- Input is a `ParsedURL` from ml.parse. Lengths count code points of the stored
  strings (IDNA ASCII host, raw percent-encoded path and query).
- Prefix normalization (prefix-1): scheme is excluded and one leading "www." is
  stripped before computing host features, since ~99.8% of Kaggle benign URLs
  carry an added "https://www." prefix.
- Empty components (like missing path or query) produce 0 for all counts,
  ratios, and Shannon entropy.
- Keyword features count generic account/sign-in words (no brand names).

- Platform features (feature set "full_platform") describe the registrable
  label under the Public Suffix List *including private suffixes*, so for
  "abc123.github.io" the label is the tenant name "abc123". They are appended
  after the original 45, which every other feature set still uses unchanged.

Each feature belongs to a component (host, path, query) and a group (structure,
composition, entropy, keywords) so ablations can drop one group at a time.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable

import numpy as np

from ml.groups import registrable_domain
from ml.parse import PREFIX_NORMALIZATION, ParsedURL, strip_www
from ml.popularity import POP_FEATURES, POPULARITY_VERSION, popularity_features

FEATURE_SCHEMA_VERSION = "fs-1"

KEYWORDS = ("login", "signin", "logon", "verify", "verification", "account", "update", "secure", "security",
            "confirm", "password", "passwd", "banking", "wallet", "billing", "payment", "invoice", "suspend",
            "unlock", "recover", "auth", "webscr", "session", "validate")
_KEYWORD_RE = re.compile("|".join(sorted(KEYWORDS, key=len, reverse=True)))
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_EXT = re.compile(r"\.(php|html?|aspx?|jsp|cgi|exe|zip|js)$", re.I)

COMPONENTS = ("host", "path", "query")
GROUPS = ("structure", "composition", "entropy", "keywords")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _composition(prefix: str, s: str) -> dict[str, float]:
    n = len(s)
    digits = sum(ch.isdigit() for ch in s)
    letters = sum(ch.isalpha() for ch in s)
    special = n - digits - letters
    return {
        f"{prefix}_digits": digits,
        f"{prefix}_letters": letters,
        f"{prefix}_special": special,
        f"{prefix}_digit_ratio": digits / n if n else 0.0,
        f"{prefix}_special_ratio": special / n if n else 0.0,
        f"{prefix}_upper": sum(ch.isupper() for ch in s),
        f"{prefix}_pct_encoded": len(_PCT.findall(s)),
    }


def _platform(host: str, is_ip: bool) -> dict[str, float]:
    public = registrable_domain(host, is_ip)
    private = registrable_domain(host, is_ip, private=True)
    label = private.split(".")[0] if private else ""
    n = len(label)
    return {
        "host_shared_platform": int(bool(public and private and public != private)),
        "host_reg_label_len": n,
        "host_reg_label_entropy": _entropy(label),
        "host_reg_label_digit_ratio": sum(ch.isdigit() for ch in label) / n if n else 0.0,
        "host_reg_label_hyphens": label.count("-"),
    }


def extract(url: ParsedURL) -> dict[str, float]:
    """Feature dict in FEATURE_NAMES order for one parsed URL."""
    host = strip_www(url.host, url.is_ip)
    labels = [] if url.is_ip else host.split(".")
    reg = registrable_domain(host, url.is_ip)
    sub_depth = max(0, len(labels) - len(reg.split("."))) if reg else 0
    path = url.path
    query = url.query
    segments = [p for p in path.split("/") if p]
    params = [p for p in query.split("&") if p] if query else []
    values = [p.split("=", 1)[1] if "=" in p else "" for p in params]

    f: dict[str, float] = {
        # host structure
        "host_len": len(host),
        "host_labels": len(labels),
        "host_subdomain_depth": sub_depth,
        "host_max_label_len": max((len(x) for x in labels), default=0),
        "host_hyphens": host.count("-"),
        "host_is_ip": int(url.is_ip),
        "host_explicit_port": int(url.port is not None),
        "host_punycode": int("xn--" in host),
        # path structure
        "path_len": len(path),
        "path_depth": len(segments),
        "path_max_segment_len": max((len(s) for s in segments), default=0),
        "path_has_file_ext": int(bool(_EXT.search(segments[-1]))) if segments else 0,
        "path_double_slash": path.count("//"),
        "path_at_sign": path.count("@"),
        # query structure
        "query_len": len(query),
        "query_params": len(params),
        "query_max_value_len": max((len(v) for v in values), default=0),
        "query_has_url": int("http" in query.lower() or "www." in query.lower()),
    }
    for comp, s in (("host", host), ("path", path), ("query", query)):
        f.update(_composition(comp, s))
        f[f"{comp}_entropy"] = _entropy(s)
        f[f"{comp}_keywords"] = len(_KEYWORD_RE.findall(s.lower()))
    f.update(_platform(host, url.is_ip))
    return {name: f[name] for name in FEATURE_NAMES}


def _tag(name: str) -> tuple[str, str]:
    comp = name.split("_", 1)[0]
    if name.endswith("_entropy"):
        return comp, "entropy"
    if name.endswith("_keywords"):
        return comp, "keywords"
    suffix = name.split("_", 1)[1]
    if suffix in ("digits", "letters", "special", "digit_ratio", "special_ratio", "upper", "pct_encoded"):
        return comp, "composition"
    return comp, "structure"


BASE_FEATURE_NAMES: tuple[str, ...] = (
    "host_len", "host_labels", "host_subdomain_depth", "host_max_label_len", "host_hyphens", "host_is_ip",
    "host_explicit_port", "host_punycode",
    "path_len", "path_depth", "path_max_segment_len", "path_has_file_ext", "path_double_slash", "path_at_sign",
    "query_len", "query_params", "query_max_value_len", "query_has_url",
    *(f"{c}_{s}" for c in COMPONENTS for s in ("digits", "letters", "special", "digit_ratio", "special_ratio", "upper",
                                                  "pct_encoded", "entropy", "keywords")),
)
PLATFORM_FEATURE_NAMES: tuple[str, ...] = (
    "host_shared_platform", "host_reg_label_len", "host_reg_label_entropy", "host_reg_label_digit_ratio",
    "host_reg_label_hyphens",
)
FEATURE_NAMES: tuple[str, ...] = BASE_FEATURE_NAMES + PLATFORM_FEATURE_NAMES
FEATURE_TAGS: dict[str, tuple[str, str]] = {n: _tag(n) for n in FEATURE_NAMES}

# Pre-registered feature subsets for full, host-only, and single-group ablations,
# plus "full_platform" (added after those results were frozen).
FEATURE_SETS: dict[str, tuple[str, ...]] = {
    "full": BASE_FEATURE_NAMES,
    "host_only": tuple(n for n in BASE_FEATURE_NAMES if FEATURE_TAGS[n][0] == "host"),
    **{f"no_{g}": tuple(n for n in BASE_FEATURE_NAMES if FEATURE_TAGS[n][1] != g) for g in ("keywords", "entropy", "structure")},
    "full_platform": FEATURE_NAMES,
}
# Trusted-data experiment (2026-12-09): fs-1 plus the Tranco popularity feature (ml.popularity, pop-1).
FEATURE_SETS["full_pop"] = (*FEATURE_SETS["full"], *POP_FEATURES)
FEATURE_SETS["full_platform_pop"] = (*FEATURE_SETS["full_platform"], *POP_FEATURES)
FEATURE_SETS["host_only_pop"] = (*FEATURE_SETS["host_only"], *POP_FEATURES)
ALL_FEATURE_NAMES: tuple[str, ...] = (*FEATURE_NAMES, *POP_FEATURES)
POP_SCHEMA_VERSION = f"{FEATURE_SCHEMA_VERSION}+{POPULARITY_VERSION}"
SCHEMA_VERSIONS = (FEATURE_SCHEMA_VERSION, POP_SCHEMA_VERSION)


def uses_popularity(names) -> bool:
    return any(n in POP_FEATURES for n in names)


def schema_version_for(names) -> str:
    return POP_SCHEMA_VERSION if uses_popularity(names) else FEATURE_SCHEMA_VERSION


def extract_all(url: ParsedURL, popularity: dict[str, int] | None = None) -> dict[str, float]:
    """fs-1 features, plus the pop-1 feature when a popularity table is given."""
    f = extract(url)
    if popularity is not None:
        f.update(popularity_features(url, popularity))
    return f


def schema() -> dict:
    return {
        "version": FEATURE_SCHEMA_VERSION,
        "prefix_normalization": PREFIX_NORMALIZATION,
        "features": [{"name": n, "component": FEATURE_TAGS[n][0], "group": FEATURE_TAGS[n][1]} for n in FEATURE_NAMES],
        "keywords": list(KEYWORDS),
        "length_unit": "unicode code points of the stored string (host punycode, path/query percent-encoded)",
    }


def matrix(urls: Iterable[ParsedURL], names: Iterable[str] = FEATURE_NAMES) -> np.ndarray:
    names = tuple(names)
    rows = [extract(u) for u in urls]
    return np.array([[r[n] for n in names] for r in rows], dtype=np.float64).reshape(len(rows), len(names))
