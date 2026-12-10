"""Domain popularity feature (pop-1) from a frozen Tranco top-sites list.

One extra feature, `host_popularity_log_rank`, is log10 of the Tranco rank of
the URL's registrable domain (after prefix-1 removes one leading "www."), or
UNLISTED when the domain is not in the table (and for IP hosts). The table is
cut to the configured top-N, so rank 1 gives 0.0, rank 10,000 gives 4.0 and
anything below the cut gives UNLISTED.

It is a feature, never an allowlist: phishing pages on popular platforms
(free site builders, form and file hosts) keep their platform's rank, and the
model learns from the labelled data how much that rank should count.

At inference the table travels with the model: training copies it next to
model.joblib as popularity.csv and records its SHA-256 in the manifest; the
loader refuses a table whose hash differs.
"""

from __future__ import annotations

import csv
import math
from pathlib import Path

from ml.config import sha256_file
from ml.groups import registrable_domain
from ml.parse import ParsedURL, strip_www

POPULARITY_VERSION = "pop-1"
POP_FEATURE = "host_popularity_log_rank"
POP_FEATURES = (POP_FEATURE,)
UNLISTED = 7.0  # log10 of 10 million: worse than any rank in a top-1M list
TABLE_FILE = "popularity.csv"


def load_tranco(path: str | Path, top_n: int) -> dict[str, int]:
    """Tranco CSV ("rank,domain", no header) -> {domain: rank} for ranks <= top_n."""
    table: dict[str, int] = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if len(row) < 2 or not row[0].strip().isdigit():
                continue
            rank = int(row[0])
            if rank > top_n:
                break
            table.setdefault(row[1].strip().lower().rstrip("."), rank)
    if not table:
        raise ValueError(f"{path}: no ranked domains found")
    return table


def write_table(table: dict[str, int], path: str | Path) -> str:
    path = Path(path)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        for dom, rank in sorted(table.items(), key=lambda kv: kv[1]):
            w.writerow([rank, dom])
    return sha256_file(path)


def read_table(path: str | Path, sha256: str | None = None) -> dict[str, int]:
    if sha256 is not None and sha256_file(path) != sha256:
        raise ValueError("popularity table does not match its manifest hash")
    return load_tranco(path, top_n=10**9)


def lookup_rank(url: ParsedURL, table: dict[str, int]) -> int | None:
    if url.is_ip:
        return None
    host = strip_www(url.host, url.is_ip)
    reg = registrable_domain(host, False)
    for key in (reg, host):
        if key and key in table:
            return table[key]
    return None


def popularity_features(url: ParsedURL, table: dict[str, int]) -> dict[str, float]:
    rank = lookup_rank(url, table)
    return {POP_FEATURE: UNLISTED if rank is None else math.log10(rank)}
