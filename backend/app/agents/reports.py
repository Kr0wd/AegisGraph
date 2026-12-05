from typing import Literal

from pydantic import BaseModel

from app.models import FeedRecord

Severity = Literal["low", "medium", "high", "unknown"]


class Evidence(BaseModel):
    id: str  # E1, E2, ... assigned when the report is built
    source: str
    relation: str
    target: str


class RelatedNode(BaseModel):
    type: str
    value: str
    hops: int


class Observed(BaseModel):
    """Facts read directly from the graph. Never produced by the model."""

    origin: Literal["graph"] = "graph"
    indicator: str
    in_graph: bool
    details: FeedRecord = FeedRecord()
    related: list[RelatedNode] = []
    evidence: list[Evidence] = []


class Assessment(BaseModel):
    """Model-generated conclusions. Treat as opinion; verify against `observed`."""

    origin: Literal["ai"] = "ai"
    severity: Severity
    summary: str
    rationale: str
    recommended_actions: list[str] = []
    cited_evidence: list[str] = []  # Evidence ids; unknown ids are dropped by the workflow


class InvestigationReport(BaseModel):
    workflow: str
    observed: Observed
    assessment: Assessment | None = None  # None when no assessment could be made; see gaps
    gaps: list[str] = []
