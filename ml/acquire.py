"""Acquire and freeze source snapshots.

Examples:
  # After manually downloading Kaggle (requires login):
  python -m ml.acquire snapshot kaggle
  python -m ml.acquire snapshot phishtank --retrieved-at 2026-12-04T18:00:00Z

  # Keyless downloads:
  python -m ml.acquire fetch phishtank
  python -m ml.acquire fetch openphish

  # Verify files still match their frozen SHA-256 hashes:
  python -m ml.acquire verify

Each snapshot saves file name, SHA-256, byte size, line count, UTC retrieval
time, and terms to <raw_dir>/<source>/snapshot.json and (without any URLs) to
<artifacts_dir>/snapshots/<source>.json. `prepare` refuses to run if a source
file changes after being frozen. OpenPhish is only used for the external
positive-only check and is never committed or packaged.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from ml.config import REPO_ROOT, load_config, repo_path, sha256_file, write_json

SOURCES_FILE = REPO_ROOT / "configs" / "sources.json"
USER_AGENT = "phishguard-academic-project/0.1 (offline research pipeline)"
FETCHABLE = {"phishtank", "openphish", "tranco", "phiusiil", "commoncrawl"}
TRUSTED = ("tranco", "phiusiil", "commoncrawl")  # trusted-data experiment (configs/experiment-trusted.json)


def _sources_meta() -> dict:
    return json.loads(SOURCES_FILE.read_text(encoding="utf-8"))


def _utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _count_lines(path: Path) -> int:
    with open(path, "rb") as f:
        return sum(1 for _ in f)


def snapshot_path(cfg: dict, source: str) -> Path:
    return repo_path(cfg["paths"]["raw_dir"]) / source / "snapshot.json"


def write_snapshot(cfg: dict, source: str, file: Path, retrieved_at: str | None, method: str,
                   extra: dict | None = None) -> dict:
    if not file.exists():
        raise FileNotFoundError(file)
    meta = _sources_meta()[source]
    if retrieved_at:
        when = retrieved_at
        when_note = "given on the command line"
    else:
        mtime = datetime.fromtimestamp(file.stat().st_mtime, UTC).replace(microsecond=0)
        when = mtime.isoformat().replace("+00:00", "Z")
        when_note = "file modification time (approximate)"
    try:
        rel = file.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        rel = file.name
    record = {
        "source": source,
        "name": meta["name"],
        "provider_url": meta["url"],
        "file": rel,
        "file_name": file.name,
        "sha256": sha256_file(file),
        "bytes": file.stat().st_size,
        "lines": _count_lines(file),
        "retrieved_at_utc": when,
        "retrieved_at_note": when_note,
        "snapshot_recorded_at_utc": _utc_now(),
        "acquisition_method": method,
        "terms": meta["terms"],
        "redistribution": meta["redistribution"],
        "role": meta["role"],
        **(extra or {}),
    }
    write_json(snapshot_path(cfg, source), record)
    write_json(repo_path(cfg["paths"]["artifacts_dir"]) / "snapshots" / f"{source}.json", record)
    return record


def load_snapshot(cfg: dict, source: str) -> dict:
    p = snapshot_path(cfg, source)
    if not p.exists():
        raise SystemExit(
            f"No frozen snapshot for '{source}'. Place the file at {cfg['sources'][source]['file']} "
            f"and run: python -m ml.acquire snapshot {source}"
        )
    return json.loads(p.read_text(encoding="utf-8"))


def verify_snapshot(cfg: dict, source: str) -> dict:
    snap = load_snapshot(cfg, source)
    file = repo_path(cfg["sources"][source]["file"])
    if not file.exists():
        raise SystemExit(f"{source}: {file} is missing")
    actual = sha256_file(file)
    if actual != snap["sha256"]:
        raise SystemExit(
            f"{source}: {file} changed since it was frozen (sha256 {actual[:12]} != {snap['sha256'][:12]}). "
            "Re-run `python -m ml.acquire snapshot` only if you intend to replace the snapshot, "
            "and record the change in docs/experiment_log.md."
        )
    return snap


def fetch(cfg: dict, source: str) -> dict:
    if source not in FETCHABLE:
        meta = _sources_meta()[source]
        raise SystemExit(f"{source} cannot be fetched automatically. {meta['acquisition']}")
    if source not in cfg["sources"]:
        raise SystemExit(f"{source} is not configured here. Use --config configs/experiment-trusted.json")
    url = _sources_meta()[source]["url"]
    dest = repo_path(cfg["sources"][source]["file"])
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise SystemExit(f"{dest} already exists. Move it away first; snapshots are never overwritten silently.")
    started = _utc_now()
    if source in TRUSTED:
        return _fetch_trusted(cfg, source, url, dest, started)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as resp, tempfile.NamedTemporaryFile(
        delete=False, dir=dest.parent
    ) as tmp:
        shutil.copyfileobj(resp, tmp)
    Path(tmp.name).replace(dest)
    return write_snapshot(cfg, source, dest, started, f"fetched from {url}")


def _fetch_trusted(cfg: dict, source: str, url: str, dest: Path, started: str) -> dict:
    from ml import trusted_fetch as tf

    if source == "tranco":
        list_id = tf.fetch_tranco(dest)
        return write_snapshot(cfg, source, dest, started, f"fetched from {tf.TRANCO_ZIP}",
                              {"tranco_list_id": list_id, "permalink": f"https://tranco-list.eu/list/{list_id}/1000000"})
    if source == "phiusiil":
        tf.fetch_phiusiil(url, dest)
        return write_snapshot(cfg, source, dest, started, f"fetched from {url}")
    tranco = verify_snapshot(cfg, "tranco")
    t = cfg["trusted"]
    info = tf.fetch_commoncrawl(repo_path(cfg["sources"]["tranco"]["file"]), dest, domains=t["cc_domains"],
                                per_domain=t["cc_per_domain"], fetch_limit=t["cc_fetch"], delay=t["cc_delay_seconds"],
                                seed=cfg["seed"], crawl=t["cc_crawl"])
    return write_snapshot(cfg, source, dest, started, "sampled from the Common Crawl URL index (index only, no pages)",
                          {**info, "tranco_list_id": tranco.get("tranco_list_id"), "tranco_sha256": tranco["sha256"]})


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("snapshot", help="freeze a file that is already in place")
    s.add_argument("source", choices=["kaggle", "phishtank", "openphish", *TRUSTED])
    s.add_argument("--file", default=None, help="defaults to the path in the config")
    s.add_argument("--retrieved-at", default=None, help="UTC time the file was downloaded (ISO 8601)")
    f = sub.add_parser("fetch", help="download a keyless feed and freeze it")
    f.add_argument("source", choices=sorted(FETCHABLE))
    v = sub.add_parser("verify", help="check source files against their snapshots")
    v.add_argument("sources", nargs="*", default=["kaggle", "phishtank"])
    args = ap.parse_args(argv)
    cfg = load_config(args.config)

    if args.cmd == "snapshot":
        file = Path(args.file) if args.file else repo_path(cfg["sources"][args.source]["file"])
        if not file.exists():
            print(f"Missing {file}. {_sources_meta()[args.source]['acquisition']}", file=sys.stderr)
            return 2
        rec = write_snapshot(cfg, args.source, file, args.retrieved_at, "manual download")
    elif args.cmd == "fetch":
        rec = fetch(cfg, args.source)
    else:
        for src in args.sources:
            rec = verify_snapshot(cfg, src)
            print(f"{src}: OK {rec['sha256'][:12]} ({rec['lines']} lines, retrieved {rec['retrieved_at_utc']})")
        return 0
    print(f"{rec['source']}: froze {rec['file_name']} sha256={rec['sha256'][:12]} lines={rec['lines']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
