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
    urls = wikipedia_links()
    (out / "wikipedia_links.txt").write_text("\n".join(urls), encoding="utf-8")
    print(f"wikipedia_links.txt done ({len(urls)} links)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
