"""Generate the three versioned synthetic lab suites (fixtures/lab/<suite_id>.json).

    python -m ml.lab_fixtures

Every URL uses the reserved .example or .test TLDs (RFC 2606/6761) and is
checked by exact domain-label boundary. Brands are fictional
("zentrabank"); no real organisation is imitated and nothing is live.

Each suite holds template FAMILIES. Families are assigned to one partition:
  * "eval"    fixtures are what the lab measures (at most 100 originals x 5 variants);
  * "augment" fixtures are the only fixtures the augmentation defense may train on.
So evaluation and augmentation never share a template family, not just an ID.
Scenario labels (1 = scenario phishing, 0 = scenario-negative control) are
simulated; they are not evidence about real websites.

Suites
  lexical-structure-v1      structure changes to host and path (no invariant: sensitivity)
  keyword-dependence-v1     keyword substitution/removal on positives, plus the
                            fictional brand-token path check on benign controls
  parser-normalization-v1   URL forms that must not change the result
                            (declared invariant "same_score")
"""

from __future__ import annotations

import json
import random
from urllib.parse import urlsplit, urlunsplit

from ml.config import REPO_ROOT

OUT = REPO_ROOT / "fixtures" / "lab"
SEED = 20261205
RESERVED_TLDS = ("example", "test")
MAX_ORIGINALS = 100
MAX_VARIANTS = 5
BRAND = "zentrabank"  # fictional brand token
WORDS = ["acme", "harbor", "maple", "orbit", "summit", "cedar", "nova", "pixel", "atlas", "river", "lumen", "quarry"]
TOPICS = ["annual-report", "community-garden", "winter-festival", "bridge-repairs", "library-hours", "school-board"]
SYNONYMS = {"login": "portal", "signin": "enter", "verify": "review", "account": "profile", "update": "refresh",
            "secure": "main", "confirm": "done", "billing": "orders", "payment": "orders", "auth": "gate",
            "recover": "return", "session": "ref", "password": "phrase"}

# (family id, scenario label, template). {w} word, {n} number, {h} hex, {t} tld, {topic} topic
LEXICAL = [
    ("LP1", 1, "http://{w}-account-verify.{t}/login/confirm.php?id={n}"),
    ("LP2", 1, "https://secure.{w}{n}.{t}/signin?session={h}"),
    ("LP3", 1, "http://{w}.{t}/wp-content/{h}/update/index.php"),
    ("LP4", 1, "http://login-{w}-{n}.{t}/account/billing/verify"),
    ("LP5", 1, "https://{w}{n}-support.{t}/auth/recover?user={n}&token={h}"),
    ("LP6", 1, "http://{w}.{t}/{h}/payment/confirm.html"),
    ("LC1", 0, "https://{w}.{t}/docs/getting-started"),
    ("LC2", 0, "https://news.{w}.{t}/2026/12/{topic}"),
    ("LC3", 0, "https://{w}.{t}/products?id={n}"),
    ("LC4", 0, "https://shop.{w}.{t}/cart"),
]
KEYWORD = [
    ("KP1", 1, "http://{w}-{n}.{t}/secure/login/verify-account.php"),
    ("KP2", 1, "https://{w}.{t}/account/update/billing?session={h}"),
    ("KP3", 1, "http://{w}{n}.{t}/signin/confirm/password-recover"),
    ("KP4", 1, "https://portal.{w}.{t}/auth/payment/verify?id={n}"),
    ("KP5", 1, "http://{w}-{w2}.{t}/login.php?account={n}"),
    ("KC1", 0, "https://news.{w}.{t}/articles/{topic}"),
    ("KC2", 0, "https://{w}.{t}/blog/{topic}"),
    ("KC3", 0, "https://library.{w}.{t}/catalog/{topic}?page={n}"),
    ("KC4", 0, "https://{w}.{t}/events/{topic}"),
]
PARSER = [
    ("PP1", 1, "http://{w}-verify.{t}/account/login.php?id={n}"),
    ("PP2", 1, "https://secure-{w}{n}.{t}/signin/update"),
    ("PP3", 1, "http://{w}.{t}/{h}/billing/confirm.html"),
    ("PC1", 0, "https://{w}.{t}/docs/install"),
    ("PC2", 0, "https://news.{w}.{t}/2026/{topic}"),
    ("PC3", 0, "https://{w}.{t}/about/team"),
]


def _fill(tpl: str, rng: random.Random) -> str:
    w, w2 = rng.sample(WORDS, 2)
    return tpl.format(
        w=w,
        w2=w2,
        n=rng.randint(2, 999),
        h="".join(rng.choice("0123456789abcdef") for _ in range(10)),
        t=rng.choice(RESERVED_TLDS),
        topic=rng.choice(TOPICS),
    )


def _with(url: str, *, host=None, path=None, query=None, scheme=None, fragment=None) -> str:
    p = urlsplit(url)
    return urlunsplit((scheme if scheme is not None else p.scheme, host if host is not None else p.netloc,
                       path if path is not None else p.path, query if query is not None else p.query,
                       fragment if fragment is not None else p.fragment))


def lexical_variants(url: str) -> list[tuple[str, str, str]]:
    p = urlsplit(url)
    segs = [s for s in p.path.split("/") if s]
    return [
        ("add_subdomains", _with(url, host="cdn.static." + p.netloc), "none"),
        ("deepen_path", _with(url, path="/content/archive/2026" + p.path), "none"),
        ("drop_query", _with(url, query=""), "none"),
        ("flatten_host", _with(url, host=p.netloc.replace("-", "")), "none"),
        ("shorten_path", _with(url, path="/" + (segs[-1] if segs else "")), "none"),
    ]


def keyword_variants(url: str, label: int) -> list[tuple[str, str, str]]:
    p = urlsplit(url)
    if label == 1:
        def swap(s: str) -> str:
            for k, v in sorted(SYNONYMS.items(), key=lambda kv: -len(kv[0])):
                s = s.replace(k, v)
            return s
        neutral_path = swap(p.path)
        kept = [s for s in p.path.split("/") if s and not any(k in s for k in SYNONYMS)]
        return [
            ("synonym_path", _with(url, path=neutral_path), "none"),
            ("synonym_all", _with(url, host=swap(p.netloc), path=neutral_path, query=swap(p.query)), "none"),
            ("remove_keyword_segments", _with(url, path="/" + "/".join(kept)), "none"),
            ("uppercase_keywords", _with(url, path=p.path.upper()), "none"),
            ("brand_token_path", _with(url, path=f"/{BRAND}" + p.path), "none"),
        ]
    # benign controls: test adding a fictional brand token and account words to the path
    return [
        ("brand_token_path", _with(url, path=f"/{BRAND}" + p.path), "none"),
        ("brand_token_segment", _with(url, path=p.path + f"/{BRAND}-statement"), "none"),
        ("brand_and_login_path", _with(url, path=f"/{BRAND}/login" + p.path), "none"),
        ("login_help_page", _with(url, path=p.path + "/login-help"), "none"),
        ("account_word_path", _with(url, path=p.path + "/account-settings"), "none"),
    ]


def parser_variants(url: str) -> list[tuple[str, str, str]]:
    p = urlsplit(url)
    host = p.netloc
    first = next((i for i, ch in enumerate(p.path) if ch.isalpha()), None)
    enc_path = p.path if first is None else p.path[:first] + f"%{ord(p.path[first]):02X}" + p.path[first + 1:]
    swapped_scheme = "https" if p.scheme == "http" else "http"
    return [
        ("upper_scheme_host", urlunsplit((p.scheme.upper(), host.upper(), p.path, p.query, "")), "same_score"),
        ("explicit_default_port", _with(url, host=f"{host}:{443 if p.scheme == 'https' else 80}"), "same_score"),
        ("add_fragment", _with(url, fragment="top"), "same_score"),
        ("pct_encode_unreserved", _with(url, path=enc_path), "same_score"),
        ("www_and_scheme_swap", _with(url, scheme=swapped_scheme, host="www." + host), "same_score"),
    ]


SUITES = {
    "lexical-structure-v1": ("Lexical-structure sensitivity: subdomains, path depth, query removal, hyphens, path length.",
                             LEXICAL, lambda u, lab: lexical_variants(u)),
    "keyword-dependence-v1": ("Keyword dependence: neutral synonyms and keyword removal on scenario-phishing URLs; "
                              "fictional brand token and account words added to benign controls (path cue check).",
                              KEYWORD, keyword_variants),
    "parser-normalization-v1": ("Parser and normalization consistency: forms of the same URL that must score identically "
                                "(case, default port, fragment, percent-encoded unreserved characters, www/scheme).",
                                PARSER, lambda u, lab: parser_variants(u)),
}


def is_reserved(host: str) -> bool:
    labels = host.lower().rstrip(".").split(":")[0].split(".")
    return len(labels) >= 2 and labels[-1] in RESERVED_TLDS


def build_suite(suite_id: str, per_family_eval: int, per_family_aug: int, rng: random.Random) -> dict:
    desc, families, make_variants = SUITES[suite_id]
    fixtures = []
    for i, (fam, label, tpl) in enumerate(families):
        partition = "augment" if i % 3 == 2 else "eval"
        n = per_family_aug if partition == "augment" else per_family_eval
        for k in range(n):
            url = _fill(tpl, rng)
            variants = [{"variant_id": f"{fam}-{k}-{j}", "transform": t, "url": v, "invariant": inv}
                        for j, (t, v, inv) in enumerate(make_variants(url, label)[:MAX_VARIANTS])]
            fixtures.append({"parent_id": f"{fam}-{k}", "family": fam, "partition": partition, "scenario_label": label,
                             "url": url, "variants": variants})
    evals = [f for f in fixtures if f["partition"] == "eval"]
    assert len(evals) <= MAX_ORIGINALS, suite_id
    for f in fixtures:
        for u in [f["url"], *(v["url"] for v in f["variants"])]:
            assert is_reserved(urlsplit(u).hostname or ""), u
    return {
        "suite_id": suite_id,
        "version": suite_id.rsplit("-", 1)[1],
        "description": desc,
        "seed": SEED,
        "synthetic": True,
        "reserved_tlds": list(RESERVED_TLDS),
        "fictional_brand_token": BRAND,
        "validity_rule": "the variant parses with the scanner's parser (explicit http/https) and its host ends in a reserved TLD",
        "budget": {"max_originals": MAX_ORIGINALS, "max_variants_per_original": MAX_VARIANTS,
                   "max_evaluations": MAX_ORIGINALS * (MAX_VARIANTS + 1)},
        "families": [{"family": f, "scenario_label": lab, "partition": "augment" if i % 3 == 2 else "eval"}
                     for i, (f, lab, _) in enumerate(families)],
        "fixtures": fixtures,
    }


def generate() -> list[str]:
    rng = random.Random(SEED)
    OUT.mkdir(parents=True, exist_ok=True)
    written = []
    sizes = {"lexical-structure-v1": (12, 12), "keyword-dependence-v1": (14, 12), "parser-normalization-v1": (16, 12)}
    for sid, (ev, aug) in sizes.items():
        suite = build_suite(sid, ev, aug, rng)
        (OUT / f"{sid}.json").write_text(json.dumps(suite, indent=1) + "\n", encoding="utf-8")
        written.append(sid)
    return written


if __name__ == "__main__":
    for sid in generate():
        s = json.loads((OUT / f"{sid}.json").read_text())
        ev = [f for f in s["fixtures"] if f["partition"] == "eval"]
        print(f"{sid}: {len(ev)} eval originals ({sum(f['scenario_label'] for f in ev)} scenario-phishing), "
              f"{len(s['fixtures']) - len(ev)} augment originals")
