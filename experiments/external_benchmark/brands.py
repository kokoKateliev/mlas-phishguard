"""Brand impersonation features (prototype).

A brand is the name of a popular site (Tranco) that phishing in the TRAINING data names somewhere other than its own
domain. Features for one URL:
  brand_elsewhere   brand appears in the subdomain, path or query, but the registrable domain is not that brand's
  brand_in_domain   the registrable label contains a brand but is not it (paypal-secure.com)
  brand_lookalike   the registrable label is 1 edit (2 for long names) from a brand but not equal (paypa1.com)
  is_brand_domain   the registrable label is itself a brand (its own site)
"""
import re
from collections import Counter

from ml.groups import registrable_domain

TOKEN = re.compile(r"[a-z0-9]+")


def reg_label(u):
    reg = registrable_domain(u.host, u.is_ip)
    return (reg.split(".")[0] if reg else ""), reg or ""


def outside_text(u, reg):
    sub = u.host[: -len(reg)] if reg and u.host.endswith(reg) else ("" if reg else u.host)
    return (sub + " " + u.path + " " + u.query).lower()


def build_brands(train_rows, ranks, top=5000, min_phish=8, ratio=4.0):
    """train_rows: [(ParsedURL, label)]. Returns a sorted list of brand names."""
    cands = {d.split(".")[0] for d, r in ranks.items() if r <= top}
    cands = {c for c in cands if len(c) >= 4 and c.isalpha()}
    ph, lg = Counter(), Counter()
    n_ph = sum(y for _, y in train_rows) or 1
    n_lg = (len(train_rows) - n_ph) or 1
    for u, y in train_rows:
        lab, reg = reg_label(u)
        toks = set(TOKEN.findall(outside_text(u, reg))) & cands
        toks.discard(lab)
        (ph if y else lg).update(toks)
    keep = [c for c in cands if ph[c] >= min_phish and (ph[c] / n_ph) >= ratio * ((lg[c] + 1) / n_lg)]
    return sorted(keep)


def _edit1(a, b, limit):
    """True if Levenshtein(a, b) <= limit (small limits only)."""
    if abs(len(a) - len(b)) > limit:
        return False
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
        if min(cur) > limit:
            return False
        prev = cur
    return prev[-1] <= limit


class BrandFeatures:
    names = ("brand_elsewhere", "brand_in_domain", "brand_lookalike", "is_brand_domain")

    def __init__(self, brands):
        self.brands = list(brands)
        self.set = set(brands)
        self.by_len = {}
        for b in brands:
            self.by_len.setdefault(len(b), []).append(b)

    def __call__(self, u):
        lab, reg = reg_label(u)
        toks = set(TOKEN.findall(outside_text(u, reg)))
        elsewhere = len((toks & self.set) - {lab})
        in_domain = int(lab not in self.set and any(b in lab for b in self.brands if len(b) >= 5))
        look = 0
        if lab and lab not in self.set and len(lab) >= 5:
            lim = 1 if len(lab) < 9 else 2
            for n in range(len(lab) - lim, len(lab) + lim + 1):
                if any(_edit1(lab, b, lim) for b in self.by_len.get(n, ())):
                    look = 1
                    break
        return [elsewhere, in_domain, look, int(lab in self.set)]
