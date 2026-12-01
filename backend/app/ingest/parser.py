import json
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from app.models import Indicator

_adapter = TypeAdapter(Indicator)


def parse_feed(records: list[dict]) -> tuple[list[Indicator], list[dict]]:
    """Validate and normalize records. Returns (indicators, errors); bad records don't abort the feed."""
    ok, errors = [], []
    for i, rec in enumerate(records):
        try:
            ok.append(_adapter.validate_python(rec))
        except ValidationError as e:
            errors.append({"index": i, "error": e.errors(include_url=False, include_input=False)[0]["msg"]})
    return ok, errors


def load_feed(path: str | Path) -> tuple[list[Indicator], list[dict]]:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, list):
        raise ValueError("feed must be a JSON list")  # noqa: TRY004 - ValueError is this loader's documented error type
    return parse_feed(data)
