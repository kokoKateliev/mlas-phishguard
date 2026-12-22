"""Create the data/ folders and download every dataset in the README's data table.

    python -m ml.download_data                  # asks which datasets you want
    python -m ml.download_data --main-only      # no question: only Kaggle, PhishTank and OpenPhish (a minute)
    python -m ml.download_data --all            # no question: all nine (10 to 30 minutes, 200 MB)
    python -m ml.download_data --folders-only   # only create the folders

Without a terminal to ask in (a script, CI) it downloads everything.
Files that are already there are kept, so the command can be run again after a
failed download and only fetches what is missing. One failing source doesn't stop
the others. The links and the step-by-step Kaggle instructions are in datalinks.md.
Nothing in the lists is visited.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import sys
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path

from ml.acquire import USER_AGENT, fetch, snapshot_path, write_snapshot
from ml.config import load_config, repo_path, sha256_file

FOLDERS = ("data/raw/kaggle", "data/raw/phishtank", "data/raw/phishtank-2026-12-09", "data/raw/openphish", "data/extra")
KAGGLE_API = "https://www.kaggle.com/api/v1/datasets/download/siddharthkumar25/malicious-and-benign-urls"
KAGGLE_SHA256 = "e40f2383fb3542b168087b96e43096de196e14ab049c49092771a31c244f3133"  # the file used in the report
KAGGLE_HELP = """Kaggle did not give us the file. Do one of these, then run this command again:
  A) In the browser: sign in at https://www.kaggle.com, open
     https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls, press Download and
     put the zip (or the urldata.csv inside it) in data/raw/kaggle/.
  B) With an API token: create one at https://www.kaggle.com/settings/api ("Generate New Token") and save it
     in a file called access_token in the .kaggle folder of your home directory, or set KAGGLE_API_TOKEN.
  Every step is written out in datalinks.md."""


def kaggle_auth() -> str | None:
    """The Authorization header for Kaggle, from the places its own command-line tool uses, or None.

    Kaggle served this public dataset without one on 22 December 2026, so None is fine as long as that holds."""
    folder = Path(os.environ.get("KAGGLE_CONFIG_DIR") or Path.home() / ".kaggle")
    token = os.environ.get("KAGGLE_API_TOKEN", "").strip()
    if not token and (folder / "access_token").exists():
        token = (folder / "access_token").read_text(encoding="utf-8-sig").strip()
    if token:
        return f"Bearer {token}"
    user, key = os.environ.get("KAGGLE_USERNAME"), os.environ.get("KAGGLE_KEY")
    if not (user and key) and (folder / "kaggle.json").exists():
        saved = json.loads((folder / "kaggle.json").read_text(encoding="utf-8-sig"))
        user, key = saved["username"], saved["key"]
    if user and key:
        return "Basic " + base64.b64encode(f"{user}:{key}".encode()).decode()
    return None


def _download(url: str, dest: Path, auth: str | None = None) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if auth:
        req.add_unredirected_header("Authorization", auth)  # Kaggle redirects to a storage host: keep the key off it
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as f:
        shutil.copyfileobj(resp, f)


def _unzip_csv(archive: Path, dest: Path) -> None:
    part = dest.with_suffix(".part")
    with zipfile.ZipFile(archive) as z:
        member = next((n for n in z.namelist() if Path(n).name == dest.name), None)
        if member is None:
            raise RuntimeError(f"{archive.name} has no {dest.name} in it")
        with z.open(member) as src, open(part, "wb") as out:
            shutil.copyfileobj(src, out)
    part.replace(dest)


def get_kaggle(cfg: dict) -> str:
    dest = repo_path(cfg["sources"]["kaggle"]["file"])
    if dest.exists() and snapshot_path(cfg, "kaggle").exists():
        return "already there"
    method = "manual download"
    if not dest.exists():
        archive = next(iter(sorted(dest.parent.glob("*.zip"))), None)
        if archive:  # downloaded in the browser
            _unzip_csv(archive, dest)
        else:
            tmp = dest.parent / "kaggle-download.part"
            try:
                _download(KAGGLE_API, tmp, kaggle_auth())
                _unzip_csv(tmp, dest)
            except (urllib.error.URLError, zipfile.BadZipFile) as e:
                raise RuntimeError(f"{e}\n{KAGGLE_HELP}") from e
            finally:
                tmp.unlink(missing_ok=True)
            method = f"fetched from {KAGGLE_API}"
    write_snapshot(cfg, "kaggle", dest, None, method)
    if sha256_file(dest) != KAGGLE_SHA256:
        return "done, but this is NOT the same file as in the report (the hash differs)"
    return "done, same file as in the report"


def get_feed(cfg: dict, source: str) -> str:
    dest = repo_path(cfg["sources"][source]["file"])
    if dest.exists():
        if snapshot_path(cfg, source).exists():
            return "already there"
        write_snapshot(cfg, source, dest, None, "manual download")
        return "already there, hash recorded"
    return f"done ({fetch(cfg, source)['lines']} lines)"


def get_phishtank(cfg: dict) -> str:
    result = get_feed(cfg, "phishtank")
    copy = repo_path(load_config("configs/experiment-blend.json")["sources"]["phishtank"]["file"])
    if not copy.exists():  # the blend config reads the feed from its own folder
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo_path(cfg["sources"]["phishtank"]["file"]), copy)
    return result


def get_lists(out: Path, names: tuple[str, ...], make: Callable[[], tuple]) -> str:
    """Write the lists that `make` downloads (one per name) to out, unless they are all there."""
    if all((out / n).exists() for n in names):
        return "already there"
    sizes = []
    for name, content in zip(names, make(), strict=True):
        data = content if isinstance(content, bytes) else "\n".join(content).encode("utf-8")
        part = out / f"{name}.part"
        part.write_bytes(data)
        part.replace(out / name)
        sizes.append(f"{name} {len(data) / 1e6:.0f} MB")
    return f"done ({', '.join(sizes)})"


def extra_steps(out: Path) -> dict[str, Callable[[], str]]:
    """The blend's extra lists, with the pinned versions of ml.fetch_extra. Wikipedia is last: it often rate-limits."""
    from ml import fetch_extra as fe

    return {
        "Phishing.Database": lambda: get_lists(out, ("phishing_database.txt",), lambda: (fe._get(fe.PHISHING),)),
        "JPCERT/CC": lambda: get_lists(out, ("jpcert.txt",), lambda: (fe.jpcert(),)),
        "Tranco": lambda: get_lists(out, ("tranco.csv",), lambda: (fe.tranco().encode("utf-8"),)),
        "Hacker News": lambda: get_lists(out, ("hackernews.txt",), lambda: (fe.hacker_news(),)),
        "PhreshPhish": lambda: get_lists(out, ("phreshphish_phish.txt", "phreshphish_legit.txt"), fe.phreshphish),
        "Wikipedia": lambda: get_lists(out, ("wikipedia_links.txt",), lambda: (fe.wikipedia_links(),)),
    }


def run(steps: dict[str, Callable[[], str]]) -> list[str]:
    """Run every step, print what happened and return the names of those that failed."""
    failed = []
    for name, step in steps.items():
        print(f"{name}: ...", flush=True)
        try:
            print(f"{name}: {step()}", flush=True)
        except ImportError as e:
            print(f"{name}: FAILED, {e}. Run: pip install -r requirements.txt -r requirements-blend.txt", flush=True)
            failed.append(name)
        except (Exception, SystemExit) as e:  # one source must not stop the others
            print(f"{name}: FAILED, {e}", flush=True)
            failed.append(name)
    return failed


def ask_main_only() -> bool:
    """Ask in the terminal which datasets to download; True means only the main ones."""
    print("""Which datasets do you want to download?
  1) Main only: Kaggle, PhishTank and OpenPhish. Enough for the main results. About a minute, 45 MB.
  2) Everything: the main ones plus the six extra lists that only the blend model needs (Phishing.Database,
     JPCERT/CC, Tranco, Hacker News, PhreshPhish, Wikipedia). 10 to 30 minutes, 200 MB.""")
    while True:
        answer = input("Type 1 or 2 and press Enter: ").strip()
        if answer in ("1", "2"):
            return answer == "1"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--main-only", action="store_true",
                       help="don't ask; only Kaggle, PhishTank and OpenPhish, without the six extra blend lists")
    group.add_argument("--all", action="store_true", help="don't ask; download all nine datasets")
    group.add_argument("--folders-only", action="store_true", help="create the folders and download nothing")
    args = ap.parse_args(argv)
    for folder in FOLDERS:
        repo_path(folder).mkdir(parents=True, exist_ok=True)
    print("Folders ready: " + ", ".join(FOLDERS))
    if args.folders_only:
        return 0
    main_only = args.main_only
    if not (main_only or args.all) and sys.stdin.isatty():
        try:
            main_only = ask_main_only()
        except (EOFError, KeyboardInterrupt):
            print("\nStopped, nothing was downloaded.")
            return 1

    cfg = load_config()
    failed = run({"Kaggle": lambda: get_kaggle(cfg), "PhishTank": lambda: get_phishtank(cfg),
                  "OpenPhish": lambda: get_feed(cfg, "openphish")})
    if not main_only:
        out = repo_path("data/extra")
        try:
            failed += run(extra_steps(out))
        except ImportError as e:
            print(f"Extra lists: FAILED, {e}. Run: pip install -r requirements.txt -r requirements-blend.txt")
            failed.append("extra lists")
        else:
            from ml.fetch_extra import check

            print("\nExtra lists compared with the ones we used:")
            check(out)
    print("\nThe new hashes replaced ours in artifacts/snapshots/. To get ours back: git restore artifacts/snapshots")
    if failed:
        print(f"Not downloaded: {', '.join(failed)}. Run the same command again to retry only these.")
        return 1
    print("All downloads are in data/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
