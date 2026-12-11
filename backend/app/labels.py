"""The user's own link labels (safe / phishing) and the Inbox model trained on them.

Labels are stored only on this machine, in <mailbox dir>/labels.json
(data/mailbox by default, git-ignored), keyed by the prefix-1 normalized URL.
They are never logged or sent anywhere. Training (ml.email_adapt) runs in a
background thread; one run at a time.
"""

from __future__ import annotations

import json
import threading
import traceback
from datetime import UTC, datetime
from pathlib import Path

from ml.email_adapt import MIN_LABELS, default_labels_path, load_labels
from ml.parse import URLRejected, parse_url

MAX_LABELS = 20_000
_lock = threading.Lock()
_job: dict = {"status": "idle"}


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _path() -> Path:
    return default_labels_path()


def _read() -> dict:
    try:
        data = json.loads(_path().read_text(encoding="utf-8"))
        return data if isinstance(data.get("labels"), dict) else {"labels": {}}
    except (OSError, json.JSONDecodeError, AttributeError):
        return {"labels": {}}


def _write(data: dict) -> None:
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=0), encoding="utf-8")
    tmp.replace(p)


def key_for(url: str) -> str:
    return parse_url(url, missing_scheme="reject").normalized_key


def all_labels() -> dict[str, str]:
    """url -> 'safe' | 'phishing'."""
    with _lock:
        return {v["url"]: v["label"] for v in _read()["labels"].values()}


def label_keys() -> dict[str, str]:
    """normalized URL key -> 'safe' | 'phishing' (what the inbox scan looks up)."""
    with _lock:
        return {k: v["label"] for k, v in _read()["labels"].items()}


def counts() -> dict[str, int]:
    labs = all_labels().values()
    return {"safe": sum(v == "safe" for v in labs), "phishing": sum(v == "phishing" for v in labs)}


def set_labels(items: list[tuple[str, str]]) -> tuple[int, int]:
    """items: (url, 'safe' | 'phishing' | 'none'). Returns (changed, rejected)."""
    changed = rejected = 0
    with _lock:
        data = _read()
        labs = data["labels"]
        for url, label in items:
            try:
                k = key_for(url)
            except URLRejected:
                rejected += 1
                continue
            if label == "none":
                changed += labs.pop(k, None) is not None
            elif k in labs or len(labs) < MAX_LABELS:
                labs[k] = {"url": url, "label": label, "at": _now()}
                changed += 1
            else:
                rejected += 1
        _write(data)
    return changed, rejected


# ------------------------------------------------------------------ training

def job() -> dict:
    with _lock:
        return dict(_job)


def start_training() -> dict:
    global _job
    labels = load_labels(_path())
    with _lock:
        if _job.get("status") == "running":
            return dict(_job)
        if len(labels) < MIN_LABELS:
            raise ValueError(f"Label at least {MIN_LABELS} links first (you have {len(labels)}).")
        _job = {"status": "running", "started_at_utc": _now(), "labels": len(labels), "progress": []}
    threading.Thread(target=_run, args=(labels,), daemon=True).start()
    return job()


def _run(labels) -> None:
    global _job
    from backend.app import models
    from ml.config import load_config
    from ml.email_adapt import adapt

    def log(msg: str) -> None:
        with _lock:
            _job["progress"] = [*_job.get("progress", []), msg][-20:]

    try:
        rep = adapt(load_config(None), labels, log=log)
        (_path().parent / "inbox_model_report.json").write_text(json.dumps(rep, indent=1), encoding="utf-8")
        models.registry.reload()
        with _lock:
            _job.update(status="complete", finished_at_utc=_now(), report=rep)
    except Exception as exc:  # report, never crash the API
        traceback.print_exc()
        with _lock:
            _job.update(status="failed", finished_at_utc=_now(), error=str(exc)[:300])
