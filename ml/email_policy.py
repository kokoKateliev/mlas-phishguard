"""Email link policy "email-2": how the Inbox turns per-link model scores into alerts.

The models were trained on Kaggle benign URLs and PhishTank phishing URLs.
Links in real email look different: newsletters wrap every link in a
click-tracking redirect (long random tokens on an email provider's domain),
which the models score like phishing. This policy is a rule layer on top of
the frozen models. It does not change them or the reported results.

  1. Known redirect wrappers that carry the destination in the URL
     (for example google.com/url?q=..., Outlook Safe Links ?url=...) are
     unwrapped once, offline, and the destination is scored instead.
  2. Click-tracking links of known email service providers hide their
     destination in an opaque token. They are not scored and are reported as
     "tracking link, destination hidden": PhishGuard cannot assess them.
     Attackers can abuse these services too, so this is "not assessed",
     never "safe".
  3. Links to domains the user marked as trusted are not flagged.
  4. The remaining links are flagged at the model's normal (max validation F1)
     threshold. "email-1" used the stricter 1% validation FPR threshold, which
     cut false alarms further but missed about twice as much phishing.

"email-2" also stopped skipping hs-sites.com (websites hosted for HubSpot
customers) and mailgun.org: pages there can be phishing, so they are scored.

The "raw" policy (every link scored as written, as in the
Scanner) is always computed alongside, so the effect of the policy is visible.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlsplit

from ml.groups import group_for_host
from ml.parse import ParsedURL, URLRejected, parse_url

POLICY_VERSION = "email-2"

# Registrable domains used only for email click tracking (destination hidden in a token).
ESP_TRACKING_DOMAINS = {
    "sendgrid.net": "SendGrid",
    "list-manage.com": "Mailchimp",
    "mandrillapp.com": "Mailchimp Transactional",
    "hubspotlinks.com": "HubSpot",
    "awstrack.me": "Amazon SES",
    "mjt.lu": "Mailjet",
    "rs6.net": "Constant Contact",
    "exct.net": "Salesforce Marketing Cloud",
    "klclick.com": "Klaviyo",
    "klclick1.com": "Klaviyo",
    "klclick2.com": "Klaviyo",
    "klclick3.com": "Klaviyo",
    "pstmrk.it": "Postmark",
    "sparkpostmail.com": "SparkPost",
    "createsend.com": "Campaign Monitor",
    "cmail19.com": "Campaign Monitor",
    "cmail20.com": "Campaign Monitor",
    "sendibt2.com": "Brevo",
    "sendibt3.com": "Brevo",
}

# Redirect wrappers that carry the destination in a query parameter: host -> (path prefix, parameter)
REDIRECTORS = {
    "google.com": ("/url", ("q", "url")),
    "safelinks.protection.outlook.com": ("/", ("url",)),
    "l.facebook.com": ("/l.php", ("u",)),
    "lm.facebook.com": ("/l.php", ("u",)),
    "linkedin.com": ("/redir/redirect", ("url",)),
    "youtube.com": ("/redirect", ("q",)),
}


@dataclass
class LinkDecision:
    kind: str  # "scored" | "unwrapped" | "tracking" | "trusted"
    target: ParsedURL | None  # what the model should score (None = not scored)
    note: str | None = None
    provider: str | None = None
    destination: str | None = None


def _redirect_destination(p: ParsedURL) -> str | None:
    host = p.host[4:] if p.host.startswith("www.") else p.host
    for rh, (prefix, params) in REDIRECTORS.items():
        if host == rh or (rh == "safelinks.protection.outlook.com" and host.endswith("." + rh)):
            if not p.path.startswith(prefix):
                return None
            q = parse_qs(p.query, keep_blank_values=False)
            for name in params:
                if q.get(name):
                    dest = unquote(q[name][0]) if "%" in q[name][0][:12] else q[name][0]
                    return dest if dest.lower().startswith(("http://", "https://")) else None
    return None


def decide(p: ParsedURL, trusted: set[str]) -> LinkDecision:
    dest = _redirect_destination(p)
    if dest:
        try:
            inner = parse_url(dest, missing_scheme="reject")
        except URLRejected:
            inner = None
        if inner is not None:
            d = decide(inner, trusted) if _redirect_destination(inner) is None else LinkDecision("scored", inner)
            if d.kind == "scored":
                return LinkDecision("unwrapped", inner, f"Redirect via {p.host}; the destination was scored.", destination=dest)
            return LinkDecision(d.kind, d.target, f"Redirect via {p.host}. {d.note or ''}".strip(), d.provider, dest)
    reg = group_for_host(p.host, p.is_ip)
    if reg and reg in trusted:
        return LinkDecision("trusted", None, f"{reg} is on your trusted list.")
    if reg and reg in ESP_TRACKING_DOMAINS:
        prov = ESP_TRACKING_DOMAINS[reg]
        return LinkDecision("tracking", None, f"{prov} click-tracking link: the destination is hidden, so it was not assessed.", prov)
    return LinkDecision("scored", p)


def normalize_domain(d: str) -> str | None:
    d = d.strip().lower().rstrip(".")
    if "://" in d:
        d = urlsplit(d).hostname or ""
    if not d or " " in d:
        return None
    return group_for_host(d) if "." in d else None
