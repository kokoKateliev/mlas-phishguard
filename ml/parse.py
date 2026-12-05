"""Shared full-URL parser.

One parser is used for dataset preparation, for the scanner API (SC-01) and,
from M2 on, for feature extraction. It never touches the network: URLs are
treated as inert strings.

`parse_url` returns either a `ParsedURL` or raises `URLRejected` with a stable
reason code. The reason codes are what the audit counts.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

MAX_URL_LENGTH = 4096

# Stable rejection reason codes (also used by the API's field errors).
EMPTY = "EMPTY"
TOO_LONG = "TOO_LONG"
CONTROL_CHARS = "CONTROL_CHARS"
WHITESPACE = "INTERNAL_WHITESPACE"
MISSING_SCHEME = "MISSING_SCHEME"
UNSUPPORTED_SCHEME = "UNSUPPORTED_SCHEME"
CREDENTIALS = "EMBEDDED_CREDENTIALS"
MISSING_HOST = "MISSING_HOST"
INVALID_HOST = "INVALID_HOST"
INVALID_PORT = "INVALID_PORT"

REASON_MESSAGES = {
    EMPTY: "Enter a URL.",
    TOO_LONG: f"The URL is longer than {MAX_URL_LENGTH} characters.",
    CONTROL_CHARS: "The URL contains control characters.",
    WHITESPACE: "The URL contains spaces or other whitespace.",
    MISSING_SCHEME: "Start the URL with http:// or https://.",
    UNSUPPORTED_SCHEME: "Only http:// and https:// URLs are supported.",
    CREDENTIALS: "Remove the user name or password before the host (user:pass@).",
    MISSING_HOST: "The URL has no host name.",
    INVALID_HOST: "The host name is not valid.",
    INVALID_PORT: "The port must be a number from 1 to 65535.",
}

_EXPLICIT_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*)://")
_NON_WEB_SCHEME = re.compile(r"^(javascript|data|mailto|file|about|vbscript|blob|tel|sms):", re.I)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_WHITESPACE = re.compile(r"\s")
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_NUM_PART = re.compile(r"^(0x[0-9a-f]*|0[0-7]*|[1-9][0-9]*)$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


class URLRejected(ValueError):
    def __init__(self, reason: str, detail: str | None = None):
        self.reason = reason
        self.detail = detail or REASON_MESSAGES.get(reason, reason)
        super().__init__(f"{reason}: {self.detail}")


@dataclass(frozen=True)
class ParsedURL:
    scheme: str  # "http" or "https"
    scheme_inferred: bool  # True if the source row had no scheme and the policy added http://
    host: str  # lowercase, ASCII (IDNA), no trailing dot; IPs in canonical form
    is_ip: bool
    port: int | None  # None when absent or equal to the scheme default
    path: str  # raw path, "" if absent (case and percent-encoding preserved)
    query: str  # raw query without "?", "" if absent
    has_fragment: bool  # fragments are dropped from features and the canonical key
    canonical: str  # conservative canonical key (scheme kept)
    normalized_key: str  # prefix-normalized key: no scheme, no leading "www." (see normalize_prefix)

    def to_dict(self) -> dict:
        return asdict(self)


def _parse_ipv4_loose(host: str) -> str | None:
    """Canonicalize inet_aton-style IPv4 forms (decimal, hex, octal, 1-4 parts).

    Implemented by hand so the result does not depend on the operating system's
    resolver library.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(_NUM_PART.match(p) for p in parts):
        return None
    try:
        nums = [int(p, 16) if p.startswith("0x") else int(p, 8) if p.startswith("0") and len(p) > 1 else int(p)
                for p in (p if p != "0x" else "0x0" for p in parts)]
    except ValueError:
        return None
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (4 - len(head)):
        return None
    value = 0
    for n in head:
        value = value * 256 + n
    value = value * 256 ** (4 - len(head)) + last
    return str(ipaddress.IPv4Address(value))


def canonical_ip(host: str) -> str | None:
    h = host.strip("[]")
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ip) if ip.version == 4 else f"[{ip.compressed}]"
    except ValueError:
        pass
    return _parse_ipv4_loose(h) if ":" not in h else None


def _normalize_host(raw_host: str) -> tuple[str, bool]:
    host = raw_host.strip().rstrip(".").lower()
    if not host:
        raise URLRejected(MISSING_HOST)
    ip = canonical_ip(host)
    if ip is not None:
        return ip, True
    if host.startswith("["):
        raise URLRejected(INVALID_HOST, "Invalid IPv6 literal.")
    try:
        ascii_host = host.encode("idna").decode("ascii") if not host.isascii() else host
    except UnicodeError:
        raise URLRejected(INVALID_HOST, "The host name cannot be encoded (IDNA).") from None
    if len(ascii_host) > 253:
        raise URLRejected(INVALID_HOST, "The host name is longer than 253 characters.")
    labels = ascii_host.split(".")
    if not all(_LABEL.match(label) for label in labels):
        raise URLRejected(INVALID_HOST)
    return ascii_host, False


def parse_url(url: str, *, missing_scheme: str = "reject", max_length: int = MAX_URL_LENGTH) -> ParsedURL:
    """Parse an HTTP(S) URL.

    missing_scheme: "reject" (scanner API, SC-01) or "infer_http" (dataset rows
    that were stored without a scheme). An inferred scheme is recorded in
    `scheme_inferred` so the audit can show how often it happened per source.
    """
    if url is None or not isinstance(url, str):
        raise URLRejected(EMPTY)
    text = url.strip()
    if not text:
        raise URLRejected(EMPTY)
    if len(text) > max_length:
        raise URLRejected(TOO_LONG)
    if _CONTROL.search(text):
        raise URLRejected(CONTROL_CHARS)
    if _WHITESPACE.search(text):
        raise URLRejected(WHITESPACE)

    inferred = False
    m = _EXPLICIT_SCHEME.match(text)
    if m is None:
        if _NON_WEB_SCHEME.match(text):
            raise URLRejected(UNSUPPORTED_SCHEME)
        if missing_scheme != "infer_http":
            raise URLRejected(MISSING_SCHEME)
        if text.startswith("//"):
            text = text[2:]
        text = "http://" + text
        inferred = True
    scheme = (m.group(1) if m else "http").lower()
    if scheme not in _DEFAULT_PORTS:
        raise URLRejected(UNSUPPORTED_SCHEME)

    try:
        parts = urlsplit(text)
    except ValueError as exc:  # e.g. bad IPv6 brackets
        raise URLRejected(INVALID_HOST, str(exc)) from None

    netloc = parts.netloc
    if "@" in netloc:
        raise URLRejected(CREDENTIALS)
    if not netloc:
        raise URLRejected(MISSING_HOST)

    try:
        port = parts.port
    except ValueError:
        raise URLRejected(INVALID_PORT) from None
    # urlsplit accepts "host:" (empty port) and port 0
    hostport = netloc.rsplit("]", 1)[-1]
    if ":" in hostport and port is None:
        raise URLRejected(INVALID_PORT)
    if port is not None and not 1 <= port <= 65535:
        raise URLRejected(INVALID_PORT)

    raw_host = parts.hostname
    if raw_host is None:
        raise URLRejected(MISSING_HOST)
    if netloc.startswith("[") and not raw_host.startswith("["):
        raw_host = f"[{raw_host}]"
    host, is_ip = _normalize_host(raw_host)

    if port == _DEFAULT_PORTS[scheme]:
        port = None
    path, query = parts.path, parts.query
    has_fragment = bool(parts.fragment) or text.endswith("#")

    canonical = f"{scheme}://{host}{'' if port is None else f':{port}'}{path or '/'}"
    if query:
        canonical += f"?{query}"

    return ParsedURL(
        normalized_key=normalized_key(host, is_ip, port, path, query),
        scheme=scheme,
        scheme_inferred=inferred,
        host=host,
        is_ip=is_ip,
        port=port,
        path=path,
        query=query,
        has_fragment=has_fragment,
        canonical=canonical,
    )


PREFIX_NORMALIZATION = "prefix-1"


def strip_www(host: str, is_ip: bool = False) -> str:
    """Drop one leading "www." label (never from IPs or from a bare "www.<tld>")."""
    if not is_ip and host.startswith("www.") and host.count(".") >= 2:
        return host[4:]
    return host


def normalized_key(host: str, is_ip: bool, port: int | None, path: str, query: str) -> str:
    """Prefix normalization (decision of 2026-12-04, configs/experiment.json "normalization").

    Almost every Kaggle benign URL carries an added "https://www." prefix, so the scheme and a
    leading "www." would separate the classes by dataset construction. The key, and from M2
    the feature extractor, ignore both. Two URLs that differ only in that prefix are duplicates.
    """
    key = strip_www(host, is_ip) + ("" if port is None else f":{port}") + (path or "/")
    return key + (f"?{query}" if query else "")


def try_parse(url: str, **kwargs) -> tuple[ParsedURL | None, str | None]:
    """Return (parsed, None) or (None, reason_code)."""
    try:
        return parse_url(url, **kwargs), None
    except URLRejected as exc:
        return None, exc.reason
