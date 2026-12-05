"""Versioned URL normalization applied before feature extraction.

"none"   : the parsed URL as is (prefix-1 is always applied by the extractor).
"norm-1" : the normalization defense evaluated in the M4 lab. Applied the
           same way at training and inference. Rules, deliberately narrow
           (PRD: no blanket lowercasing, no repeated decoding):
           1. decode percent-encoded UNRESERVED characters (RFC 3986:
              ALPHA / DIGIT / "-" / "." / "_" / "~") once, in path and query;
              these encodings are equivalent by the RFC;
           2. collapse runs of "/" in the path to one;
           3. drop a single trailing "/" from a non-root path.
           Case in the path and query is preserved; reserved characters stay encoded.
"""

from __future__ import annotations

import re
from dataclasses import replace

from ml.parse import ParsedURL

NORMALIZATIONS = ("none", "norm-1")
_PCT = re.compile(r"%([0-9A-Fa-f]{2})")
_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _decode_unreserved(s: str) -> str:
    def sub(m: re.Match) -> str:
        ch = chr(int(m.group(1), 16))
        return ch if ch in _UNRESERVED else m.group(0).upper()
    return _PCT.sub(sub, s)


def normalize(url: ParsedURL, version: str) -> ParsedURL:
    if version == "none":
        return url
    if version != "norm-1":
        raise ValueError(f"unknown normalization {version!r}")
    path = re.sub(r"/{2,}", "/", _decode_unreserved(url.path))
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    return replace(url, path=path, query=_decode_unreserved(url.query))
