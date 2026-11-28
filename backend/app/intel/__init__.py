"""Threat-intel providers. See app/intel/base.py for the result semantics and README "External data sharing"."""

from app.config import Settings
from app.ingest.submission import Submission
from app.intel.abuseipdb import AbuseIPDB
from app.intel.base import IntelResult, Provider
from app.intel.urlhaus import URLhaus

__all__ = ["AbuseIPDB", "IntelResult", "Provider", "URLhaus", "build_providers", "lookup_all"]


def build_providers(cfg: Settings) -> list[Provider]:
    """Every provider, configured or not: one without a key answers unavailable("no_key"), never silence."""
    return [URLhaus(cfg.urlhaus_key), AbuseIPDB(cfg.abuseipdb_key)]


def lookup_all(providers: list[Provider], sub: Submission) -> list[IntelResult]:
    """One result per provider that handles this kind of indicator (an email has none). Sequential: each call is
    bounded by the fetcher's deadline."""
    return [p.lookup(sub) for p in providers if sub.kind in p.kinds]
