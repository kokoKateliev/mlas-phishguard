"""Download the extra public lists that ml.train_blend needs, into data/extra/.

    python -m ml.fetch_extra

Sources are listed in dataset_links.md. Nothing in the lists is visited.
"""

from __future__ import annotations

import csv
import io
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import date

from ml.config import repo_path

PHISHING = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
HN = "https://hn.algolia.com/api/v1/search_by_date?tags=story&hitsPerPage=1000&numericFilters="
JPCERT = "https://raw.githubusercontent.com/JPCERTCC/phishurl-list/main/{y}/{y}{m:02d}.csv"
WIKI = ("https://{lang}.wikipedia.org/w/api.php?action=query&generator=random&grnnamespace=0&grnlimit=50"
        "&prop=extlinks&ellimit=max&format=json")
PHRESHPHISH = "https://huggingface.co/datasets/phreshphish/phreshphish"
WIKI_LANGS = {"en": 4000, "de": 1000, "fr": 1000, "es": 1000, "pt": 1000, "ja": 1000, "nl": 1000}


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "link-list-client/1.0"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def jpcert(first_year: int = 2025) -> list[str]:
    """JPCERT/CC confirmed phishing URLs, one CSV per month, from January of first_year to now."""
    urls: dict[str, None] = {}
    today = date.today()
    for y in range(first_year, today.year + 1):
        for m in range(1, 13 if y < today.year else today.month + 1):
            try:
                raw = _get(JPCERT.format(y=y, m=m)).decode("utf-8-sig", "replace")
            except urllib.error.HTTPError:  # month not published yet
                continue
            for row in csv.reader(io.StringIO(raw)):
                urls.update({c.strip(): None for c in row if c.strip().startswith(("http://", "https://"))})
    return list(urls)


def phreshphish() -> tuple[list[str], list[str]]:
    """PhreshPhish (Hugging Face, CC-BY-4.0): phishing and legitimate URLs, July 2024 to September 2025.

    The parquet shards also hold page HTML (about 190 GB); only the url and label columns are read, over HTTP
    range requests. Needs `pip install pyarrow fsspec aiohttp` (not in requirements.txt)."""
    import fsspec
    import pyarrow.parquet as pq

    fs = fsspec.filesystem("https", headers={"User-Agent": "link-list-client/1.0"}, block_size=2**20)
    tree = json.loads(_get("https://huggingface.co/api/datasets/phreshphish/phreshphish/tree/main/data"))
    phish: dict[str, None] = {}
    legit: dict[str, None] = {}
    for f in sorted(x["path"] for x in tree if x["path"].endswith(".parquet")):
        with fs.open(f"{PHRESHPHISH}/resolve/main/{f}", "rb") as fh:
            t = pq.ParquetFile(fh).read(columns=["url", "label"]).to_pydict()
        for u, label in zip(t["url"], t["label"], strict=True):
            u = (u or "").strip()
            if u.startswith(("http://", "https://")) and "\n" not in u:
                (phish if label == "phish" else legit if label == "benign" else {})[u] = None
    return list(phish), list(legit)


def wikipedia_links(langs: dict[str, int] = WIKI_LANGS) -> list[str]:
    """External links of random Wikipedia articles: realistic legitimate links for setting the threshold."""
    links: dict[str, None] = {}
    for lang, target in langs.items():
        got, errors = 0, 0
        while got < target and errors < 25:
            try:
                pages = json.loads(_get(WIKI.format(lang=lang))).get("query", {}).get("pages", {})
            except (urllib.error.URLError, TimeoutError):  # rate limited: back off
                errors += 1
                time.sleep(10)
                continue
            for page in pages.values():
                for e in page.get("extlinks", []):
                    u = e.get("*", "")
                    u = "https:" + u if u.startswith("//") else u
                    if u.startswith(("http://", "https://")) and "archive.org" not in u and "wikipedia.org" not in u:
                        got += u not in links
                        links[u] = None
            time.sleep(0.5)
    return list(links)


def hacker_news(pages: int = 120) -> list[str]:
    """Links of stories with more than 5 points, newest first."""
    urls: dict[str, None] = {}
    before = None
    for _ in range(pages):
        query = "points%3E5" + (f",created_at_i%3C{before}" if before else "")
        hits = json.loads(_get(HN + query))["hits"]
        if not hits:
            break
        urls.update({h["url"]: None for h in hits if h.get("url")})
        before = hits[-1]["created_at_i"]
        time.sleep(0.3)
    return list(urls)


def main() -> int:
    out = repo_path("data/extra")
    out.mkdir(parents=True, exist_ok=True)
    (out / "phishing_database.txt").write_bytes(_get(PHISHING))
    print("phishing_database.txt done", flush=True)
    (out / "tranco.zip").write_bytes(_get(TRANCO))
    print("tranco.zip done", flush=True)
    urls = hacker_news()
    (out / "hackernews.txt").write_text("\n".join(urls), encoding="utf-8")
    print(f"hackernews.txt done ({len(urls)} links)", flush=True)
    urls = jpcert()
    (out / "jpcert.txt").write_text("\n".join(urls), encoding="utf-8")
    print(f"jpcert.txt done ({len(urls)} links)", flush=True)
    try:
        ph, lg = phreshphish()
        (out / "phreshphish_phish.txt").write_text("\n".join(ph), encoding="utf-8")
        (out / "phreshphish_legit.txt").write_text("\n".join(lg), encoding="utf-8")
        print(f"phreshphish done ({len(ph)} phishing, {len(lg)} legitimate)", flush=True)
    except ImportError:
        print("phreshphish skipped: pip install pyarrow fsspec aiohttp", flush=True)
    urls = wikipedia_links()
    (out / "wikipedia_links.txt").write_text("\n".join(urls), encoding="utf-8")
    print(f"wikipedia_links.txt done ({len(urls)} links)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
