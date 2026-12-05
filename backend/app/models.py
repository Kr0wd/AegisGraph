import ipaddress
import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer, model_validator

_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}


class Passthrough(BaseModel):
    """A record whose known fields are typed for the OpenAPI contract but whose other keys pass through untouched.
    Declared fields that were never set are left out when serialized, so no key is added, dropped or altered."""

    model_config = ConfigDict(extra="allow")

    @model_serializer(mode="wrap")
    def _only_set(self, handler):
        return {k: v for k, v in handler(self).items() if k not in type(self).model_fields or k in self.model_fields_set}


class FeedRecord(Passthrough):
    type: str | None = None
    value: str | None = None


class StoredReport(Passthrough):
    """A stored report: an InvestigationReport (workflow, observed, ...) or an AgentReport (run_id, risk, ...)."""

    workflow: str | None = None
    run_id: str | None = None
    status: str | None = None
    gaps: list[str] | None = None


class SubmissionSummary(Passthrough):
    kind: str
    target: str
    host_class: str
    flags: list[str]


class IPAddress(BaseModel):
    type: Literal["ip"] = "ip"
    value: str = Field(max_length=64)

    @field_validator("value")
    @classmethod
    def _norm(cls, v: str) -> str:
        return str(ipaddress.ip_address(v.strip()))


class Domain(BaseModel):
    type: Literal["domain"] = "domain"
    value: str = Field(max_length=300)

    @field_validator("value")
    @classmethod
    def _norm(cls, v: str) -> str:
        v = v.strip().lower().rstrip(".")
        if not _DOMAIN.match(v):
            raise ValueError(f"invalid domain: {v!r}")
        return v


class FileHash(BaseModel):
    type: Literal["hash"] = "hash"
    value: str = Field(max_length=100)
    algorithm: str | None = None

    @model_validator(mode="after")
    def _norm(self) -> "FileHash":
        self.value = self.value.strip().lower()
        algo = _HASH_LEN.get(len(self.value))
        if algo is None or not re.fullmatch(r"[0-9a-f]+", self.value):
            raise ValueError("hash must be hex md5, sha1 or sha256")
        if self.algorithm is not None and self.algorithm.lower() != algo:
            raise ValueError(f"algorithm {self.algorithm!r} does not match length")
        self.algorithm = algo
        return self


class CVE(BaseModel):
    type: Literal["cve"] = "cve"
    value: str = Field(max_length=40)

    @field_validator("value")
    @classmethod
    def _norm(cls, v: str) -> str:
        v = v.strip().upper()
        if not _CVE.match(v):
            raise ValueError(f"invalid CVE id: {v!r}")
        return v


class ThreatActor(BaseModel):
    type: Literal["actor"] = "actor"
    value: str = Field(max_length=200)
    aliases: list[str] = Field(default=[], max_length=50)

    @field_validator("value")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("actor name is empty")
        return v

    @field_validator("aliases")
    @classmethod
    def _aliases(cls, v: list[str]) -> list[str]:
        cleaned = {a.strip() for a in v if a.strip()}
        if any(len(a) > 200 for a in cleaned):
            raise ValueError("alias too long (max 200 characters)")
        return sorted(cleaned)


Indicator = Annotated[
    IPAddress | Domain | FileHash | CVE | ThreatActor, Field(discriminator="type")
]
