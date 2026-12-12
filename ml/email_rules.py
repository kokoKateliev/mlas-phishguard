"""Email-level warning signs ("rules-1"), reported next to the model's reasons.

These checks run locally on the parsed email. They explain; they do not
decide. An email is still flagged only by the link model and the email link
policy (ml.email_policy), so a rule hit never changes a verdict or a score.

  - auth_fail:        the receiving server's (topmost) Authentication-Results
                      header reports SPF, DKIM or DMARC as failed.
  - sender_mismatch:  a flagged link goes to a different domain than the From address.
  - lookalike:        a link domain (or the sender's domain) imitates a well-known
                      brand: paypa1.com, rnicrosoft.com, paypal-secure.com,
                      paypal.com.example.xyz.
  - shortener:        a link uses a URL shortener that hides its destination.
  - anchor_mismatch:  the visible link text names a different site than the link.
  - urgent_wording:   the subject or text uses pressure phrases ("verify your
                      account", "within 24 hours", "account suspended").
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ml.groups import group_for_host

RULES_VERSION = "rules-1"

SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "s.id", "t.ly", "v.gd", "bl.ink", "short.io", "shorte.st", "adf.ly", "tiny.one",
    "lnkd.in", "qrco.de", "urlz.fr", "y2u.be",
}

# Often-impersonated brands: brand label -> display domain. A registrable label equal to the brand
# (paypal.com, amazon.co.uk) is the brand itself; anything that imitates it is a lookalike.
BRANDS = {
    "paypal": "paypal.com", "apple": "apple.com", "icloud": "icloud.com", "microsoft": "microsoft.com",
    "office365": "office.com", "outlook": "outlook.com", "google": "google.com", "gmail": "gmail.com",
    "amazon": "amazon.com", "netflix": "netflix.com", "facebook": "facebook.com", "instagram": "instagram.com",
    "whatsapp": "whatsapp.com", "linkedin": "linkedin.com", "dropbox": "dropbox.com", "docusign": "docusign.com",
    "adobe": "adobe.com", "dhl": "dhl.com", "fedex": "fedex.com", "ups": "ups.com", "usps": "usps.com", "ebay": "ebay.com",
    "chase": "chase.com", "wellsfargo": "wellsfargo.com", "bankofamerica": "bankofamerica.com", "citibank": "citibank.com",
    "hsbc": "hsbc.com", "revolut": "revolut.com", "binance": "binance.com", "coinbase": "coinbase.com",
    "steampowered": "steampowered.com", "steamcommunity": "steamcommunity.com", "spotify": "spotify.com", "airbnb": "airbnb.com", "github": "github.com",
}
# Other domains of the same companies: never reported as lookalikes.
_BRAND_OWNERS = {"office", "live", "hotmail", "msn", "youtube", "googlemail", "amazonaws", "fb", "wa", "paypal-objects", "apple-cloudkit"}
# Short brand names match only as a whole part of the host, never by edit distance or homoglyphs.
_MIN_FUZZY = 5
_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"),
               ("8", "b"), ("9", "g"), ("!", "i"), ("|", "l")]

URGENT = (
    "urgent", "immediately", "immediate action", "action required", "within 24 hours", "within 48 hours", "final notice",
    "last warning", "account suspended", "account has been suspended", "account will be suspended", "account will be closed",
    "account locked", "account has been locked", "unusual activity", "suspicious activity", "unusual sign-in",
    "verify your account", "verify your identity", "confirm your identity", "confirm your account", "update your payment",
    "update your billing", "payment failed", "password expires", "password will expire", "your mailbox is full",
    "unauthorized login", "you have won", "claim your prize", "click here to avoid",
)
_URGENT_RE = re.compile(r"\b(" + "|".join(re.escape(p) for p in sorted(URGENT, key=len, reverse=True)) + r")\b", re.IGNORECASE)
_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)=(fail|softfail|permerror)\b", re.IGNORECASE)


@dataclass
class RuleHit:
    key: str
    text: str


def auth_failures(topmost_auth_results: str | None) -> list[str]:
    """Methods ("spf", "dkim", "dmarc") that the receiving server reported as failed."""
    if not topmost_auth_results:
        return []
    return sorted({m.group(1).lower() for m in _AUTH_RE.finditer(topmost_auth_results)}, key=["spf", "dkim", "dmarc"].index)


def _deglyph(s: str) -> str:
    for a, b in _HOMOGLYPHS:
        s = s.replace(a, b)
    return s


def _edit1(a: str, b: str) -> bool:
    """True when a and b differ by exactly one insertion, deletion, substitution or adjacent swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    if len(a) > len(b):
        a, b = b, a
    return any(b[:i] + b[i + 1:] == a for i in range(len(b)))


def lookalike(host: str, is_ip: bool = False) -> str | None:
    """The brand domain a host imitates, or None."""
    if is_ip or not host:
        return None
    reg = group_for_host(host)
    label = reg.split(".")[0]
    if label in BRANDS or label in _BRAND_OWNERS:
        return None  # the brand's own domain (any country suffix)
    folded = _deglyph(label)
    for brand, domain in BRANDS.items():
        if len(brand) >= _MIN_FUZZY and (folded == _deglyph(brand) or _edit1(label, brand)):
            return domain
    parts = [p for p in re.split(r"[.\-_]", host.lower()) if p]
    folded_parts = {_deglyph(p) for p in parts if len(p) >= _MIN_FUZZY}
    for brand, domain in BRANDS.items():
        if brand in parts or (len(brand) >= _MIN_FUZZY and _deglyph(brand) in folded_parts):
            return domain
    return None


def urgent_phrases(text: str, limit: int = 3) -> list[str]:
    seen: list[str] = []
    for m in _URGENT_RE.finditer(text or ""):
        p = m.group(1).lower()
        if p not in seen:
            seen.append(p)
        if len(seen) >= limit:
            break
    return seen


def _domain_of(address: str | None) -> str | None:
    return group_for_host(address) if address else None


def check(*, subject: str | None, text: str, from_domain: str | None, auth_failed: list[str],
          links: list[dict]) -> list[RuleHit]:
    """links: dicts with host, is_ip, flagged, assessed (scored by a model), anchor_mismatch, anchor_host."""
    hits: list[RuleHit] = []
    if auth_failed:
        hits.append(RuleHit("auth_fail", f"The email failed sender authentication ({', '.join(m.upper() for m in auth_failed)}): "
                                         "the From address may be forged."))
    flagged = [lk for lk in links if lk["flagged"] and lk.get("host")]
    other = sorted({group_for_host(lk["host"], lk.get("is_ip", False)) for lk in flagged} - ({from_domain} if from_domain else set()))
    if from_domain and other:
        shown = ", ".join(d.removeprefix("ip:") for d in other[:2]) + (" and others" if len(other) > 2 else "")
        hits.append(RuleHit("sender_mismatch", f"The flagged link goes to {shown}, not to the sender's domain ({from_domain})."))
    if from_domain and (brand := lookalike(from_domain)):
        hits.append(RuleHit("lookalike", f"The sender's domain {from_domain} looks like {brand}."))
    for lk in links:
        if lk.get("host") and (brand := lookalike(lk["host"], lk.get("is_ip", False))):
            hits.append(RuleHit("lookalike", f"The link domain {group_for_host(lk['host'])} looks like {brand}."))
            break
    short = sorted({group_for_host(lk["host"]) for lk in links if lk.get("host") and not lk.get("is_ip")
                    and group_for_host(lk["host"]) in SHORTENERS})
    if short:
        hits.append(RuleHit("shortener", f"A link uses the URL shortener {short[0]}, which hides the real destination."))
    for lk in links:
        if lk.get("anchor_mismatch") and lk.get("assessed"):
            hits.append(RuleHit("anchor_mismatch", f"A link's text shows {lk['anchor_host']} but the link goes to {lk['host']}."))
            break
    phrases = urgent_phrases(f"{subject or ''}\n{text}")
    if phrases:
        hits.append(RuleHit("urgent_wording", "The email uses pressure wording: " + ", ".join(f"\"{p}\"" for p in phrases) + "."))
    return hits


__all__ = ["BRANDS", "RULES_VERSION", "SHORTENERS", "RuleHit", "auth_failures", "check", "lookalike", "urgent_phrases"]
