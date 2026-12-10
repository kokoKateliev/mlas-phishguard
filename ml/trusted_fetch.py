"""Download the trusted-data sources (run on a machine with internet access).

    python -m ml.acquire fetch tranco        # current Tranco list, list ID recorded
    python -m ml.acquire fetch phiusiil      # UCI ZIP -> CSV
    python -m ml.acquire fetch commoncrawl   # needs the tranco snapshot first

Common Crawl sampling (fixed in configs/experiment-trusted.json, "trusted"):
* domains: the first `cc_domains` entries of the frozen Tranco list;
* for each domain, one query to the Common Crawl URL index (CDX API) of the
  chosen crawl, matchType=domain, status 200, text/html, at most `cc_fetch`
  rows; then a seeded random sample of `cc_per_domain` distinct URLs.
* Only the index is read. No page is fetched, and no sampled URL is visited.
* Requests are spaced by `cc_delay_seconds`; 429/5xx responses are retried
  with backoff. A domain whose query keeps failing (the index times out on
  very large sites) is retried with smaller limits (cc_fetch, then 300, then
  100); if all fail it is skipped and listed in the snapshot. Progress is appended to urls.csv.partial, so an interrupted
  run continues where it stopped. The finished file is renamed to urls.csv.
"""

from __future__ import annotations

import csv
import io
import json
import random
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

USER_AGENT = "phishguard-academic-project/0.1 (offline research pipeline)"
COLLINFO = "https://index.commoncrawl.org/collinfo.json"
TRANCO_ZIP = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_ID = "https://tranco-list.eu/top-1m-id"
CC_COLUMNS = ["url", "domain", "tranco_rank", "crawl_id", "timestamp"]


def _get(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_tranco(dest: Path) -> str:
    """Write the current list to dest (rank,domain). Returns the Tranco list ID."""
    list_id = _get(TRANCO_ID, timeout=60).decode().strip()
    with zipfile.ZipFile(io.BytesIO(_get(TRANCO_ZIP, timeout=300))) as z:
        name = next(n for n in z.namelist() if n.endswith(".csv"))
        dest.write_bytes(z.read(name))
    return list_id


def fetch_phiusiil(url: str, dest: Path) -> None:
    with zipfile.ZipFile(io.BytesIO(_get(url, timeout=600))) as z:
        name = next(n for n in z.namelist() if n.lower().endswith(".csv"))
        dest.write_bytes(z.read(name))


def latest_crawl() -> tuple[str, str]:
    info = json.loads(_get(COLLINFO, timeout=60))
    return info[0]["id"], info[0]["cdx-api"]


def cdx_query(api: str, domain: str, limit: int, retries: int = 5, sleep=time.sleep) -> list[dict]:
    q = urllib.parse.urlencode([("url", domain), ("matchType", "domain"), ("output", "json"),
                                ("fl", "url,timestamp,status,mime"), ("filter", "=status:200"),
                                ("filter", "=mime:text/html"), ("limit", str(limit))])
    for attempt in range(retries):
        try:
            body = _get(f"{api}?{q}", timeout=120).decode("utf-8", "replace")
            return [json.loads(line) for line in body.splitlines() if line.strip()]
        except urllib.error.HTTPError as e:
            if e.code == 404:  # no captures for this domain
                return []
            if e.code == 400:  # the index rejects some domain queries outright; retrying cannot help
                raise RuntimeError("Common Crawl index rejected the query (400)") from e
            if e.code not in (429, 500, 502, 503, 504):
                raise
        except (urllib.error.URLError, TimeoutError):
            pass
        sleep(min(60, 5 * 2 ** attempt))
    raise RuntimeError(f"Common Crawl index kept failing for one domain after {retries} attempts")


def sample_urls(rows: list[dict], k: int, seed: int, domain: str) -> list[dict]:
    seen, uniq = set(), []
    for r in rows:
        u = r.get("url", "")
        if u.startswith(("http://", "https://")) and len(u) <= 4096 and u not in seen:
            seen.add(u)
            uniq.append(r)
    rng = random.Random(f"{seed}|{domain}")
    return rng.sample(uniq, min(k, len(uniq)))


FALLBACK_LIMITS = (300, 100)


def query_with_fallback(api: str, domain: str, limit: int, sleep=time.sleep) -> list[dict] | None:
    """cdx_query with smaller limits after repeated failures; None if the domain has to be skipped."""
    for lim in (limit, *[x for x in FALLBACK_LIMITS if x < limit]):
        try:
            return cdx_query(api, domain, lim, retries=3, sleep=sleep)
        except RuntimeError as exc:
            if "(400)" in str(exc):
                return None
            continue
    return None


def fetch_commoncrawl(tranco_csv: Path, dest: Path, *, domains: int, per_domain: int, fetch_limit: int,
                      delay: float, seed: int, crawl: str = "latest", log=print, sleep=time.sleep) -> dict:
    if crawl == "latest":
        crawl_id, api = latest_crawl()
    else:
        crawl_id, api = crawl, f"https://index.commoncrawl.org/{crawl}-index"
    ranked = []
    with open(tranco_csv, newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if len(row) >= 2 and row[0].isdigit():
                ranked.append((int(row[0]), row[1].strip().lower()))
                if len(ranked) >= domains:
                    break
    partial = dest.with_name(dest.name + ".partial")
    done_file = partial.with_name(partial.name + ".domains")  # every domain already queried, with or without URLs
    if partial.exists():
        with open(partial, newline="", encoding="utf-8") as f:
            first = next(csv.DictReader(f), None)
        if first and first["crawl_id"] != crawl_id:
            raise SystemExit(f"{partial} was started on another crawl ({first['crawl_id']}); move it away first.")
    if not partial.exists():
        done_file.unlink(missing_ok=True)
    done = set(done_file.read_text(encoding="utf-8").split()) if done_file.exists() else set()
    new = not partial.exists()
    empty = 0
    skipped_file = partial.with_name(partial.name + ".skipped")
    if not partial.exists():
        skipped_file.unlink(missing_ok=True)
    with open(partial, "a", newline="", encoding="utf-8") as out, open(done_file, "a", encoding="utf-8") as dlog:
        w = csv.DictWriter(out, fieldnames=CC_COLUMNS)
        if new:
            w.writeheader()
        for i, (rank, dom) in enumerate(ranked, 1):
            if dom in done:
                continue
            rows = query_with_fallback(api, dom, fetch_limit, sleep=sleep)
            if rows is None:
                with open(skipped_file, "a", encoding="utf-8") as sk:
                    sk.write(dom + "\n")
                rows = []
            picked = sample_urls(rows, per_domain, seed, dom)
            empty += not picked
            for r in picked:
                w.writerow({"url": r["url"], "domain": dom, "tranco_rank": rank, "crawl_id": crawl_id,
                            "timestamp": r.get("timestamp", "")})
            out.flush()
            dlog.write(dom + "\n")
            dlog.flush()
            if i % 50 == 0:
                log(f"  {i}/{len(ranked)} domains")
            sleep(delay)
    skipped = skipped_file.read_text(encoding="utf-8").split() if skipped_file.exists() else []
    partial.replace(dest)
    done_file.unlink(missing_ok=True)
    skipped_file.unlink(missing_ok=True)
    return {"domains_skipped_index_errors": len(skipped), "skipped_domains": skipped,
            "crawl_id": crawl_id, "cdx_api": api, "domains": len(ranked), "per_domain": per_domain,
            "fetch_limit": fetch_limit, "seed": seed, "domains_without_urls_this_run": empty}
