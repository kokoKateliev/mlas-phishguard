"""Download the extra public lists that ml.train_blend needs, into data/extra/.

    python -m ml.fetch_extra

Every source is pinned so that a rebuild downloads the same lists: fixed commits
(Phishing.Database, JPCERT/CC), a fixed Tranco list ID, a fixed Hugging Face
revision (PhreshPhish), a fixed end date (Hacker News) and seeded page IDs
(Wikipedia). Hacker News and Wikipedia can still drift a little as points and
pages are edited; `python -m ml.fetch_extra --check` compares the files with the
hashes in configs/extra_data.json. Sources are listed in the README (Section 3.1).
Nothing in the lists is visited.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import time
import urllib.error
import urllib.request

import numpy as np

from ml.config import repo_path

PHISHING_COMMIT = "bd042bbfc9c8f902c3a398d963c4cd3ba17b6e54"  # 2025-12-22, the file's last change
PHISHING = ("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
            f"{PHISHING_COMMIT}/phishing-links-ACTIVE.txt")
TRANCO_ID = "GQ5JK"  # the list used by the trusted-data experiment
TRANCO = f"https://tranco-list.eu/download/{TRANCO_ID}/1000000"
HN = "https://hn.algolia.com/api/v1/search_by_date?tags=story&hitsPerPage=1000&numericFilters="
HN_BEFORE = 1796860800  # 2026-12-10 00:00 UTC: stories posted before this
JPCERT_COMMIT = "e19b194b2d23f6c6ab532cf880c99b306992473e"  # 2026-10-16, months up to 2026-09
JPCERT = "https://raw.githubusercontent.com/JPCERTCC/phishurl-list/" + JPCERT_COMMIT + "/{y}/{y}{m:02d}.csv"
JPCERT_MONTHS = [(2025, m) for m in range(1, 13)] + [(2026, m) for m in range(1, 10)]
PHRESHPHISH_REVISION = "eca603e0ecd4f698f8d4d226c088659e72681239"  # v1.0.1
PHRESHPHISH = "https://huggingface.co/datasets/phreshphish/phreshphish"
WIKI = "https://{lang}.wikipedia.org/w/api.php?action=query&pageids={ids}&prop=extlinks|info&ellimit=max&format=json"
# language: (highest article page ID on 2026-12-12, links wanted). Page IDs are drawn with a fixed seed.
WIKI_LANGS = {"en": (85_041_801, 6000), "de": (14_054_745, 1500), "fr": (17_771_914, 1500), "es": (11_665_507, 1500),
              "pt": (8_045_148, 1500), "ja": (5_333_210, 1500), "nl": (6_098_818, 1500)}
WIKI_SEED = 20261212
CHECKSUMS = "configs/extra_data.json"


def _get(url: str, tries: int = 4) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "link-list-client/1.0"})
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                return r.read()
        except (urllib.error.URLError, TimeoutError):  # rate limits and timeouts: back off and retry
            if attempt == tries - 1:
                raise
            time.sleep(10 * (attempt + 1))
    raise RuntimeError("unreachable")


def jpcert() -> list[str]:
    """JPCERT/CC confirmed phishing URLs, January 2025 to September 2026, at a fixed commit."""
    urls: dict[str, None] = {}
    for y, m in JPCERT_MONTHS:
        raw = _get(JPCERT.format(y=y, m=m)).decode("utf-8-sig", "replace")
        for row in csv.reader(io.StringIO(raw)):
            urls.update({c.strip(): None for c in row if c.strip().startswith(("http://", "https://"))})
    return list(urls)


def tranco() -> str:
    """The fixed Tranco list as rank,domain lines."""
    return _get(TRANCO).decode("utf-8").replace("\r\n", "\n")


def phreshphish() -> tuple[list[str], list[str]]:
    """PhreshPhish (Hugging Face, CC-BY-4.0): phishing and legitimate URLs, July 2024 to September 2025.

    The parquet shards also hold page HTML (about 190 GB); only the url and label columns are read, over HTTP
    range requests. Needs `pip install pyarrow fsspec aiohttp` (not in requirements.txt)."""
    import fsspec
    import pyarrow.parquet as pq

    fs = fsspec.filesystem("https", headers={"User-Agent": "link-list-client/1.0"}, block_size=2**20,
                           client_kwargs={"trust_env": True})  # use HTTPS_PROXY if set, like urllib does
    tree = json.loads(_get(f"https://huggingface.co/api/datasets/phreshphish/phreshphish/tree/{PHRESHPHISH_REVISION}/data"))
    phish: dict[str, None] = {}
    legit: dict[str, None] = {}
    for f in sorted(x["path"] for x in tree if x["path"].endswith(".parquet")):
        with fs.open(f"{PHRESHPHISH}/resolve/{PHRESHPHISH_REVISION}/{f}", "rb") as fh:
            t = pq.ParquetFile(fh).read(columns=["url", "label"]).to_pydict()
        for u, label in zip(t["url"], t["label"], strict=True):
            u = (u or "").strip()
            if u.startswith(("http://", "https://")) and "\n" not in u:
                (phish if label == "phish" else legit if label == "benign" else {})[u] = None
    return list(phish), list(legit)


def wikipedia_links(langs: dict[str, tuple[int, int]] = WIKI_LANGS, seed: int = WIKI_SEED) -> list[str]:
    """External links of Wikipedia articles chosen by seeded random page IDs (articles only, no redirects):
    realistic legitimate links for setting the threshold. The same seed gives the same pages."""
    links: dict[str, None] = {}
    for lang, (max_id, target) in langs.items():
        rng = np.random.default_rng([seed, sum(map(ord, lang))])
        got = 0
        while got < target:
            ids = sorted(int(i) for i in rng.integers(1, max_id + 1, 50))
            pages = json.loads(_get(WIKI.format(lang=lang, ids="|".join(map(str, ids))))).get("query", {}).get("pages", {})
            for pid in sorted(pages, key=int):
                page = pages[pid]
                if page.get("ns") != 0 or "redirect" in page:
                    continue
                for e in page.get("extlinks", []):
                    u = e.get("*", "")
                    u = "https:" + u if u.startswith("//") else u
                    if u.startswith(("http://", "https://")) and "archive.org" not in u and "wikipedia.org" not in u:
                        got += u not in links
                        links[u] = None
            time.sleep(0.5)
    return list(links)


def hacker_news(pages: int = 120, before: int = HN_BEFORE) -> list[str]:
    """Links of stories with more than 5 points posted before a fixed date, newest first."""
    urls: dict[str, None] = {}
    for _ in range(pages):
        query = f"points%3E5,created_at_i%3C{before}"
        hits = json.loads(_get(HN + query))["hits"]
        if not hits:
            break
        urls.update({h["url"]: None for h in hits if h.get("url")})
        before = hits[-1]["created_at_i"]
        time.sleep(0.3)
    return list(urls)


def sha256(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


FILES = ("phishing_database.txt", "tranco.csv", "hackernews.txt", "jpcert.txt", "phreshphish_phish.txt",
         "phreshphish_legit.txt", "wikipedia_links.txt")


def check(out) -> int:
    """Compare the downloaded files with the recorded hashes; differences are reported, not fatal."""
    expected = json.loads(repo_path(CHECKSUMS).read_text(encoding="utf-8"))["sha256"]
    differ = 0
    for name in FILES:
        path = out / name
        got = sha256(path) if path.exists() else "missing"
        same = got == expected.get(name)
        differ += not same
        print(f"{'same' if same else 'DIFFERENT':9s} {name}")
    if differ:
        print("Differences are expected for hackernews.txt and wikipedia_links.txt (points and pages change); "
              "any other difference means the model will not be identical.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="only compare existing files with configs/extra_data.json")
    ap.add_argument("--record", action="store_true", help="write the current files' hashes to configs/extra_data.json")
    args = ap.parse_args(argv)
    out = repo_path("data/extra")
    if args.check:
        return check(out)
    if args.record:
        sums = {name: sha256(out / name) for name in FILES if (out / name).exists()}
        repo_path(CHECKSUMS).write_bytes((json.dumps({"sha256": sums}, indent=2) + "\n").encode("utf-8"))
        print(f"recorded {len(sums)} hashes in {CHECKSUMS}")
        return 0
    out.mkdir(parents=True, exist_ok=True)
    (out / "phishing_database.txt").write_bytes(_get(PHISHING))
    print("phishing_database.txt done", flush=True)
    (out / "tranco.csv").write_bytes(tranco().encode("utf-8"))
    print(f"tranco.csv done (list {TRANCO_ID})", flush=True)
    urls = hacker_news()
    (out / "hackernews.txt").write_bytes("\n".join(urls).encode("utf-8"))
    print(f"hackernews.txt done ({len(urls)} links)", flush=True)
    urls = jpcert()
    (out / "jpcert.txt").write_bytes("\n".join(urls).encode("utf-8"))
    print(f"jpcert.txt done ({len(urls)} links)", flush=True)
    try:
        ph, lg = phreshphish()
        (out / "phreshphish_phish.txt").write_bytes("\n".join(ph).encode("utf-8"))
        (out / "phreshphish_legit.txt").write_bytes("\n".join(lg).encode("utf-8"))
        print(f"phreshphish done ({len(ph)} phishing, {len(lg)} legitimate)", flush=True)
    except ImportError:
        print("phreshphish skipped: pip install pyarrow fsspec aiohttp", flush=True)
    urls = wikipedia_links()
    (out / "wikipedia_links.txt").write_bytes("\n".join(urls).encode("utf-8"))
    print(f"wikipedia_links.txt done ({len(urls)} links)", flush=True)
    return check(out) if repo_path(CHECKSUMS).exists() else 0


if __name__ == "__main__":
    sys.exit(main())
