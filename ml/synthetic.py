"""Generate the synthetic development fixtures in fixtures/dev/.

    python -m ml.synthetic

These files imitate the column layout of the real Kaggle urldata.csv,
PhishTank online-valid.csv and the OpenPhish feed so the pipeline can be run
and tested before the real snapshots exist. Every host uses the reserved
.example / .test TLDs or the TEST-NET-1 range (192.0.2.0/24). The labels are
invented; nothing produced from these files is a measured result.

The generator deliberately includes the edge cases the pipeline must handle:
schemeless rows, exact and canonical duplicates, a cross-source label
conflict, malformed URLs, unverified PhishTank rows, Kaggle 'malicious' rows
(which must be excluded) and IP-literal hosts.
"""

from __future__ import annotations

import csv
import random
from datetime import UTC, datetime, timedelta

from ml.config import REPO_ROOT

OUT = REPO_ROOT / "fixtures" / "dev"
SEED = 7

BENIGN_PATHS = ["", "/", "/about", "/news/2026/12/update", "/products?id={n}", "/blog/post-{n}",
                "/search?q=winter+coats&page={n}", "/docs/getting-started", "/contact", "/static/app.js"]
PHISH_PATHS = ["/login", "/secure/verify-account?session={h}", "/signin/update.php?user={n}",
               "/wp-content/plugins/acc/confirm.html", "/billing/payment-review", "/{h}/index.php",
               "/account/recover?token={h}&step=2"]
WORDS = ["acme", "harbor", "maple", "orbit", "summit", "cedar", "nova", "pixel", "atlas", "river"]


def _hex(rng: random.Random, n: int = 12) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _fill(tpl: str, rng: random.Random) -> str:
    return tpl.format(n=rng.randint(1, 999), h=_hex(rng))


def generate() -> None:
    rng = random.Random(SEED)
    OUT.mkdir(parents=True, exist_ok=True)

    kaggle: list[tuple[str, str]] = []
    for i in range(45):
        host = f"{rng.choice(WORDS)}{i}.example"
        for _ in range(rng.randint(4, 9)):
            sub = rng.choice(["", "www.", "shop.", "docs."])
            scheme = rng.choice(["https://", "https://", "http://", ""])  # some rows have no scheme
            kaggle.append((f"{scheme}{sub}{host}{_fill(rng.choice(BENIGN_PATHS), rng)}", "benign"))
    for i in range(20):  # generic 'malicious' rows: excluded from the binary task
        kaggle.append((f"http://malware{i}.test/payload{i}.exe", "malicious"))
    kaggle += [
        ("https://www.acme0.example/about", "benign"),  # exact duplicate after the first acme0 rows below
        ("https://www.acme0.example/about", "benign"),
        ("HTTPS://WWW.ACME0.EXAMPLE:443/about", "benign"),  # canonical duplicate
        ("https://user:pw@acme0.example/", "benign"),  # embedded credentials
        ("http://bad port.example/", "benign"),  # whitespace
        ("javascript:alert(1)", "benign"),  # unsupported scheme
        ("http://acme0.example:99999/", "benign"),  # invalid port
        ("https://conflict-site.example/login", "benign"),  # also listed by PhishTank -> conflict
    ]
    rng.shuffle(kaggle)
    with open(OUT / "urldata.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["", "url", "label", "result"])
        for i, (url, label) in enumerate(kaggle):
            w.writerow([i, url, label, 0 if label == "benign" else 1])

    base = datetime(2026, 11, 1, tzinfo=UTC)
    phish: list[tuple[str, str]] = []
    for i in range(40):
        host = f"secure-{rng.choice(WORDS)}-{i}.test" if i % 4 else f"login.{rng.choice(WORDS)}{i}-verify.test"
        for _ in range(rng.randint(3, 8)):
            phish.append((f"{rng.choice(['http://', 'https://'])}{host}{_fill(rng.choice(PHISH_PATHS), rng)}", "yes"))
    for i in range(1, 6):
        phish.append((f"http://192.0.2.{i}/login.php?id={i}", "yes"))
    phish += [
        ("http://unverified-site.test/login", "no"),
        ("https://conflict-site.example/login", "yes"),
        ("http://secure-acme-1.test", "yes"),
        ("http://secure-acme-1.test/", "yes"),  # canonical duplicate of the row above
    ]
    with open(OUT / "online-valid.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["phish_id", "url", "phish_detail_url", "submission_time", "verified",
                    "verification_time", "online", "target"])
        for i, (url, verified) in enumerate(phish):
            pid = 9_000_000 + i
            sub = base + timedelta(hours=7 * i)
            ver = sub + timedelta(hours=rng.randint(1, 48))
            w.writerow([pid, url, f"http://www.phishtank.com/phish_detail.php?phish_id={pid}",
                        sub.isoformat(), verified, ver.isoformat() if verified == "yes" else "", "yes", "Other"])

    with open(OUT / "openphish-feed.txt", "w", encoding="utf-8") as f:
        for i in range(25):
            f.write(f"https://account-{rng.choice(WORDS)}-{i}.test/{_hex(rng, 8)}/signin\n")


if __name__ == "__main__":
    generate()
    print(f"wrote fixtures to {OUT}")
