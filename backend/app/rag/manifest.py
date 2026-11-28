"""The corpus manifest: which documents are indexed, where they came from and under what licence. A file is only
read if its SHA-256 matches the manifest (the same bytes that were reviewed), it lies inside the corpus folder and
it is small. Nothing here touches the network."""

import hashlib
import json
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_FILE_BYTES = 5_000_000
DEFAULT_MANIFEST = Path(__file__).resolve().parents[2] / "knowledge" / "manifest.json"

Format = Literal["html", "markdown", "text", "stix", "rfc"]


class ManifestError(ValueError):
    """The manifest or one of its files is unusable. Messages never include file contents."""


class Source(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,47}$")
    title: str = Field(min_length=1, max_length=300)
    publisher: str = Field(min_length=1, max_length=200)
    url: str = Field(max_length=2048)  # the canonical page of the document (provenance and citation)
    source_url: str = Field(default="", max_length=2048)  # where the bytes were downloaded from, if different
    license: str = Field(min_length=1, max_length=500)
    license_url: str = Field(max_length=2048)
    attribution: str = Field(default="", max_length=500)  # notice the licence requires us to reproduce
    version: str = Field(default="", max_length=100)
    retrieved_at: date
    format: Format
    file: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_sha256: str = Field(default="", pattern=r"^([0-9a-f]{64})?$")  # of the original download, if `file` is derived
    notes: str = Field(default="", max_length=1000)

    @field_validator("url", "source_url", "license_url")
    @classmethod
    def _https(cls, v: str) -> str:
        if v and not v.startswith("https://"):
            raise ValueError("URLs must be https")
        return v


class Manifest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    corpus_version: str
    documents: list[Source]

    @field_validator("documents")
    @classmethod
    def _unique(cls, docs: list[Source]) -> list[Source]:
        if len({d.id for d in docs}) != len(docs):
            raise ValueError("duplicate document id")
        return docs


def load_manifest(path: Path = DEFAULT_MANIFEST) -> Manifest:
    try:
        return Manifest.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError) as e:
        raise ManifestError(f"cannot read manifest: {type(e).__name__}") from None


def read_verified(source: Source, base: Path) -> bytes:
    """The bytes of `source.file`, only if they are exactly what the manifest vouches for."""
    root = base.resolve()
    path = (root / source.file).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ManifestError(f"{source.id}: file is missing or outside the corpus folder")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ManifestError(f"{source.id}: file is too large")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != source.sha256:
        raise ManifestError(f"{source.id}: file does not match the SHA-256 in the manifest")
    return data
