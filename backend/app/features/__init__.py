"""Static features of a `Submission`, emitted as `observation` evidence (PLAN-v2 phase 2).

Deterministic and offline: the same submission always yields the same items in the same order. Privacy: only
the host and the lengths of URL parts are used; an email's local part, URL credentials, path text and query
text never reach an item. Not included yet, by decision: brand-token mix (needs a verified brand dataset) and
true TLD / registrable-domain classification (needs a chosen public-suffix source)."""

from urllib.parse import urlsplit

from app.evidence import EvidenceItem
from app.features.domain import final_label, is_ip_host, labels, subdomain_depth_naive
from app.features.lexical import digit_ratio, entropy
from app.ingest.submission import Submission, hash_algorithm

SOURCE = "aegis.features"
VERSION = "features-v1"
# Digests of an empty file: a hash that says nothing about any real sample.
EMPTY_FILE_HASHES = frozenset({
    "d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
})


def extract_features(sub: Submission) -> list[EvidenceItem]:
    out: list[EvidenceItem] = []

    def add(name: str, value: bool | float | str) -> None:
        out.append(EvidenceItem(kind="observation", name=name, value=value, source=SOURCE, version=VERSION,
                                 origin="local"))

    if sub.kind in ("hash", "cve", "actor"):  # no host: host measures would be meaningless, so none are emitted
        _non_host_features(sub, add)
        return out
    host = sub.host
    ip_host = is_ip_host(host)
    add("host_class", sub.host_class)
    add("host_is_ip", ip_host)
    add("host_length", len(host))
    if not ip_host:  # label-based measures are meaningless for an address, so they are left out, not guessed
        flat = host.replace(".", "")
        add("host_label_count", len(labels(host)))
        add("subdomain_depth_naive", subdomain_depth_naive(host))
        add("final_label", final_label(host))
        add("host_entropy_bits", round(entropy(flat), 4))
        add("host_digit_ratio", round(digit_ratio(flat), 4))
        add("host_hyphen_count", host.count("-"))
    for flag in ("punycode", "idn", "mixed_script", "homoglyph", "obfuscated_ip", "userinfo", "defanged"):
        add(f"flag_{flag}", flag in sub.flags)
    if sub.kind == "url":
        parts = urlsplit(sub.value)  # already normalized by parse_submission: no credentials, no fragment
        add("url_length", len(sub.value))
        add("url_path_length", len(parts.path))
        add("url_query_length", len(parts.query))
    return out


def _non_host_features(sub: Submission, add) -> None:
    """Measurable properties of a hash, CVE id or actor name. Nothing here says whether it is malicious."""
    if sub.kind == "hash":
        add("hash_algorithm", hash_algorithm(sub.value))
        add("hash_length", len(sub.value))
        add("hash_is_empty_file", sub.value in EMPTY_FILE_HASHES)
    elif sub.kind == "cve":
        _, year, seq = sub.value.split("-")
        add("cve_year", int(year))
        add("cve_sequence_digits", len(seq))
    else:
        add("actor_name_length", len(sub.value))
        add("actor_word_count", len(sub.value.split(" ")))
        add("actor_has_digits", any(c.isdigit() for c in sub.value))
