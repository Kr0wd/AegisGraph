"""Threat-intel providers. See app/intel/base.py for the result semantics and README "External data sharing"."""

from pydantic import SecretStr

from app.config import Settings
from app.ingest.submission import Submission
from app.intel.abuseipdb import AbuseIPDB
from app.intel.base import IntelResult, Provider, ResultStore
from app.intel.urlhaus import URLhaus

__all__ = ["AbuseIPDB", "IntelResult", "Provider", "URLhaus", "build_providers", "lookup_all"]


def build_providers(cfg: Settings, store: ResultStore | None = None) -> list[Provider]:
    """Every provider, configured or not: one without a key answers unavailable("no_key"), never silence. With
    AEGIS_INTEL_MOCK_URL set (never in prod) both talk to the local mock server and tag their answers "mock"."""
    ttl = float(cfg.intel_cache_ttl_s)
    if cfg.intel_mock_url:
        from app.intel.mock_server import mock_fetch

        kw = {"fetch": mock_fetch(cfg.intel_mock_url), "mock": True, "ttl": ttl}
        return [URLhaus(SecretStr("mock"), **kw), AbuseIPDB(SecretStr("mock"), **kw)]
    return [URLhaus(cfg.urlhaus_key, ttl=ttl, store=store), AbuseIPDB(cfg.abuseipdb_key, ttl=ttl, store=store)]


def lookup_all(providers: list[Provider], sub: Submission) -> list[IntelResult]:
    """One result per provider that handles this kind of indicator (an email has none). Sequential: each call is
    bounded by the fetcher's deadline."""
    return [p.lookup(sub) for p in providers if sub.kind in p.kinds]
