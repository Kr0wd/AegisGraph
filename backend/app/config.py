import re
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_KEY_LENGTH = 16


class Settings(BaseSettings):
    """Environment-driven settings (prefix AEGIS_, optional .env). The Anthropic SDK reads its own
    credentials (ANTHROPIC_API_KEY, ...) straight from the environment; API keys here are SecretStr so they
    never appear in repr() or logs."""

    model_config = SettingsConfigDict(env_prefix="AEGIS_", env_file=".env", extra="ignore", hide_input_in_errors=True)

    app_name: str = "AegisGraph"
    env: str = "dev"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    anthropic_model: str = "claude-opus-5-5"
    anthropic_max_tokens: int = 16000
    llm_provider: Literal["anthropic", "nvidia"] = "anthropic"
    nvidia_api_key: SecretStr = SecretStr("")  # NVIDIA NIM key (nvapi-...); used when llm_provider=nvidia
    nvidia_model: str = "nvidia/nemotron-3.5-super-vl-120b-a12b"
    cors_origins: str = ""  # comma-separated explicit origins; empty = CORS disabled (same-origin / dev proxy)
    max_body_bytes: int = 1_000_000  # enforced from the Content-Length header
    database_path: str = "aegis.db"  # SQLite file for the graph; empty string = in-memory only (nothing persisted)
    api_keys: SecretStr = SecretStr("")  # comma-separated bearer keys; empty = authentication disabled
    rate_limit_per_minute: int = Field(default=120, ge=0)  # all /api requests, per client IP (0 = off)
    ai_rate_limit_per_minute: int = Field(default=10, ge=0)  # POST /api/investigate, per API key (or IP) (0 = off)
    token_ttl_days: int = Field(default=90, ge=0)  # lifetime of newly issued or rotated user tokens (0 = never expire)
    run_stale_minutes: int = Field(default=60, ge=5)  # a run still pending after this long is stale (recovered as failed)
    run_recovery_interval_s: int = Field(default=300, ge=0)  # how often stale runs are looked for (0 = at startup only)
    intel_cache_ttl_s: int = Field(default=3600, ge=0)  # how long a provider answer is reused, in memory and in PostgreSQL (0 = off)
    intel_mock_url: str = ""  # http://127.0.0.1:PORT of `python -m app.intel.mock_server`: providers use it instead of the real APIs
    agent_max_concurrent: int = Field(default=2, ge=1, le=20)  # simultaneous POST /api/submissions runs (503 when full)
    postgres_url: SecretStr = SecretStr("")  # postgresql://user:pass@host:5432/db ; empty = PostgreSQL not used
    postgres_pool_max: int = Field(default=5, ge=1, le=50)
    postgres_timeout_s: float = Field(default=5.0, gt=0)  # max wait for a pooled connection
    urlhaus_key: SecretStr = SecretStr("")  # abuse.ch Auth-Key; empty = URLhaus answers "unavailable", never "safe"
    abuseipdb_key: SecretStr = SecretStr("")  # AbuseIPDB API key; same

    @field_validator("cors_origins")
    @classmethod
    def _origins(cls, v: str) -> str:
        for o in (x.strip() for x in v.split(",") if x.strip()):
            if not o.startswith(("http://", "https://")) or o.endswith("/") or "*" in o:
                raise ValueError(f"invalid CORS origin {o!r}: use explicit origins like https://app.example.com")
        return v

    @field_validator("intel_mock_url")
    @classmethod
    def _mock(cls, v: str) -> str:
        if v and not re.fullmatch(r"http://(127\.0\.0\.1|localhost)(:\d{1,5})?", v):
            raise ValueError("AEGIS_INTEL_MOCK_URL must be http://127.0.0.1:PORT (the local mock server only)")
        return v

    @field_validator("urlhaus_key", "abuseipdb_key")
    @classmethod
    def _intel_key(cls, v: SecretStr) -> SecretStr:
        # Keys go into a request header: refuse whitespace/control characters (header injection). Never echo it.
        if not v.get_secret_value().isascii() or not v.get_secret_value().isprintable() or " " in v.get_secret_value():
            raise ValueError("threat-intel API keys must be printable ASCII without spaces")
        return v

    @field_validator("postgres_url")
    @classmethod
    def _pg(cls, v: SecretStr) -> SecretStr:
        # Never echo the value: it carries the password.
        if v.get_secret_value() and not v.get_secret_value().startswith(("postgresql://", "postgres://")):
            raise ValueError("AEGIS_POSTGRES_URL must start with postgresql://")
        return v

    @model_validator(mode="after")
    def _keys(self) -> "Settings":
        if any(len(k) < MIN_KEY_LENGTH for k in self.api_key_list):
            raise ValueError(f"every entry in AEGIS_API_KEYS must be at least {MIN_KEY_LENGTH} characters")
        if self.env == "prod" and self.intel_mock_url:
            raise ValueError("AEGIS_INTEL_MOCK_URL is for development and tests: refused when AEGIS_ENV=prod")
        if self.env == "prod" and not self.api_key_list and not self.postgres_url.get_secret_value():
            raise ValueError("AEGIS_API_KEYS must be set when AEGIS_ENV=prod (or AEGIS_POSTGRES_URL for user tokens)")
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def api_key_list(self) -> list[str]:
        return [k.strip() for k in self.api_keys.get_secret_value().split(",") if k.strip()]


settings = Settings()