"""Shared loader: training rows (as ml.train_blend builds them) and the "random links" benchmark.

Benchmark rules
- only domains (PSL-private grouping) never present in any training or validation row
- at most 3 URLs per site, so a few big sites cannot dominate
- dev / final halves by a hash of the site; fixes are designed on dev only
"""
import hashlib
import sys
from collections import Counter
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from ml.config import load_config  # noqa: E402
from ml.data import load_split, resolve_split_id  # noqa: E402
from ml.groups import group_for_host  # noqa: E402
from ml.parse import try_parse  # noqa: E402
from ml.prepare import resolve_dataset_id  # noqa: E402

SC = REPO / "data" / "scratch"
EXT = SC / "external"
BENCH = SC / "bench"
CFG = SC / "experiment.json"


def site(u):
    return group_for_host(u.host, u.is_ip, True)


def lines(p):
    return [x.strip() for x in Path(p).read_text(encoding="utf-8", errors="replace").splitlines() if x.strip()]


def half(s):
    return "final" if int(hashlib.sha256(("bench|" + s).encode()).hexdigest(), 16) % 2 else "dev"


def training_rows(seed=20261204):
    """[(ParsedURL, label, partition, source)] exactly like ml.train_blend, plus test rows separately."""
    cfg = load_config(str(CFG))
    ds = resolve_dataset_id(cfg, None)
    df = load_split(cfg, ds, resolve_split_id(cfg, ds, None))
    rng = np.random.default_rng(cfg["seed"])
    rows, test = [], []
    for raw, label, part, src in zip(df.raw_url, df.label, df.partition, df.source, strict=True):
        u = try_parse(raw, missing_scheme=cfg["parse"]["missing_scheme"])[0]
        if u is not None:
            (test if part == "test" else rows).append((u, int(label), part, src))
    held = {site(u) for u, _, p, _ in rows + test if p != "train"}
    known = {u.normalized_key for u, *_ in rows + test}

    def extra(urls, label, per, limit, src):
        seen, out = Counter(), []
        for i in rng.permutation(len(urls)):
            u = try_parse(urls[i])[0]
            if u is None or u.normalized_key in known:
                continue
            s = site(u)
            if s in held or seen[s] >= per:
                continue
            seen[s] += 1
            known.add(u.normalized_key)
            part = "val" if int(hashlib.sha256(s.encode()).hexdigest(), 16) % 100 < 15 else "train"
            out.append((u, label, part, src))
            if len(out) >= limit:
                break
        return out

    rows += extra(lines(EXT / "hn_train/urls.txt") + lines(EXT / "hn/stories.txt"), 0, 15, 80000, "hackernews")
    rows += extra(lines(EXT / "phishdb/active.txt"), 1, 4, 60000, "phishdb")
    return rows, test


def benchmark(rows, test, per=3, seed=7):
    seen_sites = {site(u) for u, *_ in rows + test}
    rng = np.random.default_rng(seed)
    out = {}
    sources = {
        "phish:phishtank_new": (BENCH / "phishtank_new.txt", 1),
        "phish:openphish": (BENCH / "openphish.txt", 1),
        "phish:jpcert": (BENCH / "jpcert.txt", 1),
        **{f"legit:wiki_{lg}": (BENCH / f"wiki_{lg}.txt", 0) for lg in ("en", "de", "fr", "es", "pt", "ja", "nl")},
    }
    taken = set()
    for name, (path, label) in sources.items():
        if not path.exists():
            continue
        urls = lines(path)
        cnt, items = Counter(), []
        for i in rng.permutation(len(urls)):
            u = try_parse(urls[i])[0]
            if u is None or u.normalized_key in taken:
                continue
            s = site(u)
            if s in seen_sites or cnt[s] >= per:
                continue
            cnt[s] += 1
            taken.add(u.normalized_key)
            items.append((u, label, half(s)))
        out[name] = items
    return out
