"""Typed evidence (PLAN-v2 design rules 1-2). Every item says what kind of claim it is, so a measurement can
never be shown as threat intelligence. Distinct from `agents.reports.Evidence`, which describes one graph edge
for the citation check in the existing workflows."""

from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
)

EvidenceKind = Literal["verified_intel", "observation", "model_prediction", "knowledge", "llm_inference"]


class EvidenceItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: EvidenceKind
    name: str = Field(max_length=64)
    # Strict members: a value keeps the exact type it was given. The lax union turned 0/1 into False/True, 1.0 into
    # True and the text "90" or "true" into an int or bool, so a score or a passage could silently change type.
    value: StrictBool | StrictInt | StrictFloat | StrictStr
    source: str = Field(max_length=64)  # who produced it, e.g. "aegis.features"
    version: str = Field(max_length=32)  # lets a stored item be reproduced or invalidated later
