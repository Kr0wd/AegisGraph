"""Indicator-id parsing shared by the graph and legacy-investigation routers."""

from fastapi import HTTPException
from pydantic import TypeAdapter, ValidationError

from app.graph.store import NodeKey, key_of
from app.models import Indicator

MAX_ID = 300
_indicator = TypeAdapter(Indicator)


def parse_id(raw: str) -> Indicator:
    """'<type>:<value>' -> normalized indicator model. Raises ValueError if malformed."""
    if len(raw) > MAX_ID:
        raise ValueError(f"indicator id too long (max {MAX_ID} characters)")
    type_, sep, value = raw.partition(":")
    if not sep:
        raise ValueError(f"indicator id must look like '<type>:<value>': {raw!r}")
    try:
        return _indicator.validate_python({"type": type_, "value": value})
    except ValidationError as e:
        raise ValueError(f"invalid indicator id {raw!r}: {e.errors(include_url=False, include_input=False)[0]['msg']}") from e


def key_or_422(raw: str) -> NodeKey:
    try:
        return key_of(parse_id(raw))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
