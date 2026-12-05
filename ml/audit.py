"""BE-01 audit: source, label, rejection, duplicate and coverage counts.

`build_data_audit` is called by ml.prepare. The CLI renders the saved audit
(and the split manifest, if present) as Markdown tables for the dataset card:

    python -m ml.audit [--dataset-id ds-...] [--split-id split-...]

The audit never contains raw URLs. Groups are identified by a short hash.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

import pandas as pd

from ml.config import load_config, repo_path, short_hash

SHORTCUT_GAP = 0.20  # flag a coverage gap of 20 percentage points or more between classes
NORMALIZED_AWAY = {"explicit_scheme", "https", "www_host"}  # not visible to features after prefix-1

_RAW_SCHEME = re.compile(r"^\s*[A-Za-z][A-Za-z0-9+.\-]*://")
_RAW_HTTPS = re.compile(r"^\s*https://", re.I)
_RAW_PREFIX = re.compile(r"^\s*[A-Za-z][A-Za-z0-9+.\-]*://")
_RAW_PATH = re.compile(r"^[^/?#]+/[^?#]+")
_RAW_WWW = re.compile(r"^www\.", re.I)
_RAW_QUERY = re.compile(r"\?.")


def _share(mask: pd.Series) -> float | None:
    return None if len(mask) == 0 else round(float(mask.mean()), 4)


def raw_coverage(raw: pd.DataFrame) -> dict:
    """String heuristics over every raw row, before any label or parse filtering."""
    out: dict = {}
    for (src, lab), g in raw.groupby(["source", "original_label"], dropna=False):
        u = g["raw_url"].fillna("")
        rest = u.str.replace(_RAW_PREFIX, "", regex=True).str.strip()
        out.setdefault(src, {})[str(lab)] = {
            "rows": int(len(g)),
            "explicit_scheme": _share(u.str.contains(_RAW_SCHEME)),
            "https": _share(u.str.contains(_RAW_HTTPS)),
            "www_host": _share(rest.str.contains(_RAW_WWW)),
            "nonempty_path": _share(rest.str.contains(_RAW_PATH)),
            "query": _share(u.str.contains(_RAW_QUERY)),
        }
    return out


def parsed_coverage(df: pd.DataFrame) -> dict:
    """Coverage over parsed records, split by source and mapped label."""
    out: dict = {}
    for (src, lab), g in df.groupby(["source", "label"]):
        out.setdefault(src, {})[{0: "benign", 1: "phishing"}[int(lab)]] = _coverage_block(g)
    return out


def _coverage_block(g: pd.DataFrame) -> dict:
    return {
        "rows": int(len(g)),
        "explicit_scheme": _share(~g["scheme_inferred"].astype(bool)),
        "https": _share(g["scheme"] == "https"),
        "www_host": _share(g["host"].str.startswith("www.")),
        "nonempty_path": _share(~g["path"].fillna("").isin(["", "/"])),
        "query": _share(g["query"].fillna("") != ""),
        "fragment": _share(g["has_fragment"].astype(bool)),
        "ip_host": _share(g["is_ip"].astype(bool)),
        "explicit_port": _share(g["port"].notna()),
    }


def shortcut_flags(kept: pd.DataFrame) -> list[dict]:
    by_class = {lab: _coverage_block(g) for lab, g in kept.groupby("label")}
    if set(by_class) != {0, 1}:
        return []
    flags = []
    for key, benign in by_class[0].items():
        if key == "rows":
            continue
        phish = by_class[1][key]
        if benign is None or phish is None:
            continue
        gap = round(phish - benign, 4)
        if abs(gap) >= SHORTCUT_GAP:
            flags.append({"property": key, "benign_share": benign, "phishing_share": phish, "gap": gap})
    return flags


def group_hash(group_id: str) -> str:
    return "g-" + short_hash(group_id, 10)


def build_data_audit(dataset_id: str, raw: pd.DataFrame, parsed: pd.DataFrame, kept: pd.DataFrame,
                     rejected: pd.DataFrame, dup_stats: dict) -> dict:
    parse_ok = parsed[parsed["parse_reason"].isna()]
    per_source = {}
    for src, g in raw.groupby("source"):
        k = kept[kept["source"] == src]
        r = rejected[rejected["source"] == src]
        per_source[src] = {
            "raw": int(len(g)),
            "original_labels": {str(a): int(b) for a, b in g["original_label"].value_counts(dropna=False).items()},
            "retained": int(len(k)),
            "retained_benign": int((k["label"] == 0).sum()),
            "retained_phishing": int((k["label"] == 1).sum()),
            "unique_hosts": int(k["host"].nunique()),
            "unique_registrable_domains": int(k["registrable_domain"].dropna().nunique()),
            "unique_groups": int(k["group_id"].nunique()),
            "ip_hosts": int(k["is_ip"].astype(bool).sum()),
            "scheme_inferred": int(k["scheme_inferred"].astype(bool).sum()),
            "rejected_by_reason": {str(a): int(b) for a, b in r["reason"].value_counts().items()},
        }
    group_labels = kept.groupby("group_id")["label"].nunique()
    sizes = kept["group_id"].value_counts()
    top = [{"group": group_hash(gid), "rows": int(n), "share": round(n / len(kept), 4),
            "phishing_rows": int((kept.loc[kept["group_id"] == gid, "label"] == 1).sum())}
           for gid, n in sizes.head(10).items()] if len(kept) else []
    return {
        "dataset_id": dataset_id,
        "contains_raw_urls": False,
        "totals": {
            "raw": int(len(raw)),
            "label_excluded": int((rejected["stage"] == "label").sum()),
            "parse_rejected": int((rejected["stage"] == "parse").sum()),
            "dedup_dropped": int((rejected["stage"] == "dedup").sum()),
            "retained": int(len(kept)),
            "retained_benign": int((kept["label"] == 0).sum()),
            "retained_phishing": int((kept["label"] == 1).sum()),
            "unique_hosts": int(kept["host"].nunique()),
            "unique_registrable_domains": int(kept["registrable_domain"].dropna().nunique()),
            "unique_groups": int(kept["group_id"].nunique()),
            "mixed_class_groups": int((group_labels > 1).sum()),
        },
        "per_source": per_source,
        "rejections_by_reason": {f"{s}/{r}": int(n) for (s, r), n in
                                 rejected.groupby(["stage", "reason"]).size().items()},
        "duplicates": dup_stats,
        "coverage_before_preparation": raw_coverage(raw),
        "coverage_parsed_before_dedup": parsed_coverage(parse_ok),
        "coverage_after_preparation": parsed_coverage(kept),
        "source_shortcut_flags": shortcut_flags(kept),
        "largest_groups": top,
    }


# ----------------------------------------------------------------- rendering

def _pct(x) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def render_markdown(audit: dict, split: dict | None) -> str:
    t = audit["totals"]
    lines = [f"# Data audit: {audit['dataset_id']}", "",
             f"Retained {t['retained']:,} of {t['raw']:,} raw rows: {t['retained_benign']:,} benign, "
             f"{t['retained_phishing']:,} phishing, {t['unique_groups']:,} groups "
             f"({t['mixed_class_groups']:,} with both classes).", "",
             "## Sources", "",
             "| Source | Raw | Retained | Benign | Phishing | Hosts | Reg. domains | Rejected by reason |",
             "|---|---:|---:|---:|---:|---:|---:|---|"]
    for src, s in audit["per_source"].items():
        rej = ", ".join(f"{k} {v:,}" for k, v in s["rejected_by_reason"].items()) or "none"
        lines.append(f"| {src} | {s['raw']:,} | {s['retained']:,} | {s['retained_benign']:,} | "
                     f"{s['retained_phishing']:,} | {s['unique_hosts']:,} | {s['unique_registrable_domains']:,} | {rej} |")
    d = audit["duplicates"]
    lines += ["", "## Duplicates and conflicts", "",
              f"- Exact duplicate strings: {d['exact_duplicate_keys']:,} keys "
              f"({d['exact_duplicate_keys_cross_source']:,} across sources), {d['exact_duplicate_extra_rows']:,} extra rows",
              f"- Canonical duplicates: {d['canonical_duplicate_keys']:,} keys "
              f"({d['canonical_duplicate_keys_cross_source']:,} across sources)",
              f"- Prefix-normalized duplicates (scheme and leading www. ignored): {d['normalized_duplicate_keys']:,} keys "
              f"({d['normalized_duplicate_keys_cross_source']:,} across sources, "
              f"{d['prefix_only_duplicate_keys']:,} differing only by prefix)",
              f"- Label conflicts quarantined (normalized key): {d['label_conflict_keys']:,} keys, {d['label_conflict_rows']:,} rows",
              "", "## Coverage after preparation", "",
              "| Source / class | Rows | Explicit scheme | HTTPS | www. host | Path | Query | IP host |",
              "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for src, by in audit["coverage_after_preparation"].items():
        for lab, c in by.items():
            lines.append(f"| {src} / {lab} | {c['rows']:,} | {_pct(c['explicit_scheme'])} | {_pct(c['https'])} | {_pct(c['www_host'])} | "
                         f"{_pct(c['nonempty_path'])} | {_pct(c['query'])} | {_pct(c['ip_host'])} |")
    flags = audit["source_shortcut_flags"]
    lines += ["", "## Source shortcut flags", ""]
    lines += [f"- **{f['property']}**: benign {_pct(f['benign_share'])} vs phishing {_pct(f['phishing_share'])}"
              + (" (removed by prefix normalization)" if f["property"] in NORMALIZED_AWAY else "")
              for f in flags] or ["- None above the 20-point threshold."]
    if split:
        lines += ["", f"## Split {split['split_id']}", "",
                  "| Partition | URLs | Benign | Phishing | Hosts | Groups | Largest group share |",
                  "|---|---:|---:|---:|---:|---:|---:|"]
        for part, c in split["partitions"].items():
            lines.append(f"| {part} | {c['urls']:,} | {c['benign']:,} | {c['phishing']:,} | {c['unique_hosts']:,} | "
                         f"{c['unique_groups']:,} | {_pct(c['largest_group_share'])} |")
        o = split["overlap"]
        lines += ["", f"Overlap across partitions: canonical URLs {o['canonical_url']}, normalized URLs {o.get('normalized_url', 'n/a')}, "
                  f"hosts {o['host']}, "
                  f"groups {o['group']} (required: 0)."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    from ml.prepare import resolve_dataset_id

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--dataset-id", default=None)
    ap.add_argument("--split-id", default=None)
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    ds = resolve_dataset_id(cfg, args.dataset_id)
    art = repo_path(cfg["paths"]["artifacts_dir"])
    audit = json.loads((art / "audit" / f"{ds}.json").read_text(encoding="utf-8"))
    split = None
    split_ptr = repo_path(cfg["paths"]["processed_dir"]) / ds / "LATEST_SPLIT"
    sid = args.split_id or (split_ptr.read_text().strip() if split_ptr.exists() else None)
    if sid:
        split = json.loads((art / "splits" / f"{sid}.json").read_text(encoding="utf-8"))
    out = art / "audit" / f"{ds}.md"
    out.write_text(render_markdown(audit, split), encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
