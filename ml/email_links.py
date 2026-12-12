"""Pull the links out of a raw email (.eml, RFC 5322) without opening anything.

Used by the Inbox scan. The message is parsed with the standard library;
HTML parts are read with a tolerant tag parser that only collects href
attributes and their anchor text. Nothing is rendered, no remote content or
attachment is opened, and no link is fetched or resolved. Attachments are
listed by name and type only.

Limits keep one email bounded: MAX_LINKS distinct links are kept per email,
and each part's text is capped at MAX_PART_CHARS.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from html.parser import HTMLParser

MAX_LINKS = 100
MAX_PART_CHARS = 2_000_000
MAX_TEXT_CHARS = 20_000
# http(s) links written in text; stops at whitespace, quotes and angle brackets
_TEXT_URL = re.compile(r"""https?://[^\s<>"'`]+""", re.IGNORECASE)
_TRAILING = ".,;:!?)]}'\""


@dataclass
class Link:
    url: str
    source: str  # "html_href" or "text"
    anchor_text: str | None = None


@dataclass
class ParsedEmail:
    subject: str | None
    sender: str | None
    date: str | None
    links: list[Link] = field(default_factory=list)
    links_truncated: bool = False
    attachments: list[dict] = field(default_factory=list)
    has_html: bool = False
    has_text: bool = False
    from_domain: str | None = None
    dkim_pass_domains: set[str] = field(default_factory=set)
    verified_sender_domain: str | None = None  # From domain, when a DKIM signature for that domain passed
    auth_failed: list[str] = field(default_factory=list)  # "spf" / "dkim" / "dmarc" failures in the topmost Authentication-Results
    text: str = ""  # visible text (plain parts, or HTML with tags removed), capped at MAX_TEXT_CHARS; used only for warning signs


class _Hrefs(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found: list[tuple[str, str]] = []
        self._open: list[list] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() in ("a", "area"):
            href = next((v for k, v in attrs if k.lower() == "href" and v), None)
            if href:
                entry = [href.strip(), ""]
                self.found.append(entry)  # type: ignore[arg-type]
                if tag.lower() == "a":
                    self._open.append(entry)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._open:
            self._open.pop()

    def handle_data(self, data):
        if self._open:
            self._open[-1][1] += data


def _clean_text_url(u: str) -> str:
    while u and u[-1] in _TRAILING:
        u = u[:-1]
    return u


def _header(msg: EmailMessage, name: str) -> str | None:
    try:
        v = msg.get(name)
    except Exception:  # malformed header
        return None
    return None if v is None else " ".join(str(v).split())[:300]


_DKIM_PASS = re.compile(r"\bdkim=pass\b[^;]*?\bheader\.(?:d|i)=@?([A-Za-z0-9.-]+)", re.IGNORECASE)


def _authenticate(msg: EmailMessage, out: ParsedEmail) -> None:
    """Read DKIM results from the TOPMOST Authentication-Results header only.

    The receiving server (for Gmail, mx.google.com) adds that header last, so it sits on top;
    any Authentication-Results lower down could have been written by the sender and is ignored.
    The sender domain counts as verified when a passing DKIM signature's domain equals the
    registrable domain of the From address (DMARC-style alignment)."""
    from email.utils import parseaddr

    from ml.groups import group_for_host
    try:
        frm = parseaddr(str(msg.get("From") or ""))[1]
        auth = msg.get_all("Authentication-Results") or []
    except Exception:
        return
    if "@" in frm:
        out.from_domain = group_for_host(frm.rsplit("@", 1)[1].strip().lower().rstrip("."))
    if auth:
        from ml.email_rules import auth_failures

        out.auth_failed = auth_failures(str(auth[0]))
        out.dkim_pass_domains = {group_for_host(d.lower().rstrip(".")) for d in _DKIM_PASS.findall(str(auth[0]))}
    if out.from_domain and out.from_domain in out.dkim_pass_domains:
        out.verified_sender_domain = out.from_domain


def parse_email(raw: bytes) -> ParsedEmail:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    out = ParsedEmail(subject=_header(msg, "Subject"), sender=_header(msg, "From"), date=_header(msg, "Date"))
    _authenticate(msg, out)
    seen: set[str] = set()

    def add(url: str, source: str, anchor: str | None = None) -> None:
        if not url or url in seen:
            return
        if len(out.links) >= MAX_LINKS:
            out.links_truncated = True
            return
        seen.add(url)
        out.links.append(Link(url=url, source=source, anchor_text=(" ".join(anchor.split())[:200] or None) if anchor else None))

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        if disp == "attachment" or (part.get_filename() and ctype not in ("text/plain", "text/html")):
            out.attachments.append({"filename": (part.get_filename() or "")[:200], "content_type": ctype})
            continue
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            text = part.get_content()
        except Exception:  # undecodable charset or transfer encoding
            payload = part.get_payload(decode=True) or b""
            text = payload.decode("utf-8", errors="replace")
        text = text[:MAX_PART_CHARS]
        if ctype == "text/html":
            out.has_html = True
            p = _Hrefs()
            try:
                p.feed(text)
                p.close()
            except Exception:
                pass
            for href, anchor in p.found:
                if href.lower().startswith(("http://", "https://")):
                    add(href, "html_href", anchor)
            # links written as plain text in the HTML; anchor text is shown, not followed, so it is skipped
            visible = re.sub(r"(?is)<a\b[^>]*>.*?</a>", " ", text)
            for m in _TEXT_URL.finditer(html.unescape(re.sub(r"<[^>]*>", " ", visible))):
                add(_clean_text_url(m.group(0)), "text")
            if len(out.text) < MAX_TEXT_CHARS:
                shown = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text[:MAX_TEXT_CHARS * 5])
                out.text += " " + " ".join(html.unescape(re.sub(r"<[^>]*>", " ", shown)).split())[:MAX_TEXT_CHARS]
        else:
            out.has_text = True
            if len(out.text) < MAX_TEXT_CHARS:
                out.text += " " + " ".join(text[:MAX_TEXT_CHARS * 2].split())[:MAX_TEXT_CHARS]
            for m in _TEXT_URL.finditer(text):
                add(_clean_text_url(m.group(0)), "text")
    out.text = out.text.strip()[:MAX_TEXT_CHARS]
    return out
