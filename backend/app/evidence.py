"""Typed evidence (PLAN-v2 design rules 1-2). Every item says what kind of claim it is, so a measurement can
never be shown as threat intelligence. Distinct from `agents.reports.Evidence`, which describes one graph edge
for the citation check in the existing workflows."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

EvidenceKind = Literal["verified_intel", "observation", "model_prediction", "knowledge", "llm_inference"]


class EvidenceItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: EvidenceKind
    name: str = Field(max_length=64)
    value: bool | int | float | str = Field(union_mode="left_to_right")  # left_to_right keeps True a bool, not 1
    source: str = Field(max_length=64)  # who produced it, e.g. "aegis.features"
    version: str = Field(max_length=32)  # lets a stored item be reproduced or invalidated later
