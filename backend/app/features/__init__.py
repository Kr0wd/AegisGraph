"""Static features of a `Submission`, emitted as `observation` evidence (PLAN-v2 phase 2).

Deterministic and offline: the same submission always yields the same items in the same order. Privacy: only
the host and the lengths of URL parts are used; an email's local part, URL credentials, path text and query
text never reach an item. Not included yet, by decision: brand-token mix (needs a verified brand dataset) and
true TLD / registrable-domain classification (needs a chosen public-suffix source)."""

from urllib.parse import urlsplit

from app.evidence import EvidenceItem
from app.features.domain import final_label, is_ip_host, labels, subdomain_depth_naive
from app.features.lexical import digit_ratio, entropy
from app.ingest.submission import Submission

SOURCE = "aegis.features"
VERSION = "features-v1"


def extract_features(sub: Submission) -> list[EvidenceItem]:
    out: list[EvidenceItem] = []

    def add(name: str, value: bool | int | float | str) -> None:
        out.append(EvidenceItem(kind="observation", name=name, value=value, source=SOURCE, version=VERSION))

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
