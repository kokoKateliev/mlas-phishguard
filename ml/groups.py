"""Host-family grouping for the grouped split.

The group of a URL is its registrable domain (eTLD+1) computed with the
Public Suffix List snapshot bundled inside the pinned `tldextract` release.
No network access is used: `suffix_list_urls=()` disables the live download.

Rules (documented in the dataset card):
* PSL private suffixes (e.g. blogspot.com, 000webhostapp.com) are NOT treated
  as suffixes, so every subdomain of a shared host falls into one large group.
  This is the conservative choice: it can over-merge unrelated sites, but it
  never splits one campaign on a shared host across partitions.
* IP literals group by their canonical address (see parse.canonical_ip).
* Hosts with no public suffix (reserved TLDs such as .example and .test used
  by fixtures, or unknown TLDs) group by their last two labels, or the whole
  host if it has a single label.
"""

from __future__ import annotations

from functools import lru_cache

import tldextract

_EXTRACTORS: dict[bool, tldextract.TLDExtract] = {}


def _extractor(private: bool) -> tldextract.TLDExtract:
    if private not in _EXTRACTORS:
        _EXTRACTORS[private] = tldextract.TLDExtract(
            suffix_list_urls=(), cache_dir=None, include_psl_private_domains=private
        )
    return _EXTRACTORS[private]


def psl_version() -> str:
    return f"tldextract=={tldextract.__version__} bundled snapshot"


@lru_cache(maxsize=1 << 20)
def group_for_host(host: str, is_ip: bool = False, private: bool = False) -> str:
    if is_ip:
        return f"ip:{host}"
    ext = _extractor(private)(host)
    if ext.suffix and ext.domain:
        return f"{ext.domain}.{ext.suffix}"
    labels = host.split(".")
    return ".".join(labels[-2:])


def registrable_domain(host: str, is_ip: bool = False, private: bool = False) -> str | None:
    """The PSL registrable domain, or None for IPs and suffix-less hosts."""
    if is_ip:
        return None
    ext = _extractor(private)(host)
    return f"{ext.domain}.{ext.suffix}" if ext.suffix and ext.domain else None
