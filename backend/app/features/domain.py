"""Structural measurements of a host name. Pure functions, no network, no public-suffix data.

Without a public-suffix list the registrable domain is unknowable ("co.uk" is a suffix, "example.co.uk" is
not), so nothing here claims a TLD: `final_label` is simply the last dot-separated label, and
`subdomain_depth_naive` assumes a two-label registrable domain (wrong for multi-label suffixes)."""

import ipaddress


def is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def labels(host: str) -> list[str]:
    return host.split(".")


def final_label(host: str) -> str:
    return labels(host)[-1]


def subdomain_depth_naive(host: str) -> int:
    return max(len(labels(host)) - 2, 0)
