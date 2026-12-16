"""Fetch new training data (URL text only; nothing is visited).

    pqenv/Scripts/python.exe -I fetch_new.py <repo>

- PhreshPhish (Hugging Face, CC-BY-4.0): only the url/label/date columns, read over HTTP from the parquet shards.
- TweetFeed month.csv (CC0): type=url rows tagged phishing.
- Phishunt feed (CC0).
- GDELT 2.0 event exports (news article links, legitimate): the last N 15-minute files.
"""
import csv
import io
import json
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

UA = {"User-Agent": "link-list-client/1.0"}
OUT = Path(sys.argv[1]) / "data/scratch/external2"


def get(url, timeout=120):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return r.read()


def save(sub, name, lines):
    d = OUT / sub
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text("\n".join(lines), encoding="utf-8")
    print(f"{sub}/{name}: {len(lines)}", flush=True)


def phreshphish():
    import fsspec
    import pyarrow.parquet as pq
    fs = fsspec.filesystem("https", headers=UA, block_size=2 ** 20)
    tree = json.loads(get("https://huggingface.co/api/datasets/phreshphish/phreshphish/tree/main/data"))
    for split in ("train", "test"):
        rows = []
        for f in sorted(x["path"] for x in tree if x["path"].startswith(f"data/{split}-")):
            url = f"https://huggingface.co/datasets/phreshphish/phreshphish/resolve/main/{f}"
            for attempt in range(3):
                try:
                    with fs.open(url, "rb") as fh:
                        pf = pq.ParquetFile(fh)
                        cols = [c for c in ("url", "label", "date") if c in pf.schema_arrow.names]
                        t = pf.read(columns=cols)
                    break
                except Exception as exc:  # noqa: BLE001
                    print("  retry", f, type(exc).__name__, str(exc)[:80], flush=True)
                    time.sleep(5)
            else:
                continue
            d = t.to_pydict()
            for i in range(t.num_rows):
                rows.append((str(d.get("date", [""] * t.num_rows)[i] or ""), str(d["label"][i]), d["url"][i]))
            print(f"  {f}: {t.num_rows} rows (cols {cols})", flush=True)
        d = OUT / "phreshphish"
        d.mkdir(parents=True, exist_ok=True)
        with open(d / f"{split}.csv", "w", encoding="utf-8", newline="") as fh:
            csv.writer(fh).writerows(rows)
        print(f"phreshphish {split}: {len(rows)}", flush=True)


def tweetfeed():
    raw = get("https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/month.csv").decode("utf-8", "replace")
    out = []
    for row in csv.reader(io.StringIO(raw)):
        if len(row) >= 5 and row[2].strip().lower() == "url" and "phishing" in row[4].lower():
            out.append(row[3].strip())
    save("tweetfeed", "phishing.txt", out)


def phishunt():
    save("phishunt", "feed.txt", [x.strip() for x in get("https://phishunt.io/feed.txt").decode("utf-8", "replace").split() if x.strip()])


def gdelt(files=400):
    master = get("http://data.gdeltproject.org/gdeltv2/masterfilelist.txt", timeout=600).decode("utf-8", "replace")
    exports = [ln.split()[-1] for ln in master.splitlines() if ln.endswith(".export.CSV.zip")]
    # spread over the last ~2 years, one file every few days, for variety
    pick = exports[-70000::max(1, 70000 // files)][:files]
    urls = {}
    for u in pick:
        try:
            z = zipfile.ZipFile(io.BytesIO(get(u, timeout=60)))
            for line in io.TextIOWrapper(z.open(z.namelist()[0]), "utf-8", errors="replace"):
                last = line.rstrip("\n").split("\t")[-1]
                if last.startswith(("http://", "https://")):
                    urls[last] = None
        except Exception as exc:  # noqa: BLE001
            print("  gdelt skip", type(exc).__name__, flush=True)
        time.sleep(0.2)
    save("gdelt", "urls.txt", list(urls))


if __name__ == "__main__":
    for fn in (tweetfeed, phishunt, gdelt, phreshphish):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            print(fn.__name__, "FAILED", type(exc).__name__, str(exc)[:200], flush=True)
