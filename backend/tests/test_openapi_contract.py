"""API contract: the app's OpenAPI document must equal tests/contracts/openapi.json, which was captured from the app
before the phase 12b router split. A mismatch means a path, method, parameter, request/response schema or status code
changed. For an *intentional* API change, regenerate the snapshot, then review the diff in the commit:

    UPDATE_OPENAPI_CONTRACT=1 python -m pytest tests/test_openapi_contract.py
"""

import json
import os
from pathlib import Path

from app.config import Settings
from app.main import create_app

CONTRACT = Path(__file__).parent / "contracts" / "openapi.json"


def current_spec() -> dict:
    # No database and no keys: the schema does not depend on configuration.
    app = create_app(Settings(_env_file=None, database_path="", postgres_url=""))
    return json.loads(json.dumps(app.openapi(), sort_keys=True))


def test_openapi_schema_matches_the_contract():
    spec = current_spec()
    if os.environ.get("UPDATE_OPENAPI_CONTRACT") == "1":
        CONTRACT.write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    expected = json.loads(CONTRACT.read_text(encoding="utf-8"))

    # Compared piece by piece first, so a failure names the route or schema that changed.
    assert sorted(spec["paths"]) == sorted(expected["paths"]), "routes added or removed"
    for path, operations in expected["paths"].items():
        assert sorted(spec["paths"][path]) == sorted(operations), f"methods changed on {path}"
        for method, operation in operations.items():
            assert spec["paths"][path][method] == operation, f"{method.upper()} {path} changed"
    assert sorted(spec["components"]["schemas"]) == sorted(expected["components"]["schemas"]), "schemas added or removed"
    for name, schema in expected["components"]["schemas"].items():
        assert spec["components"]["schemas"][name] == schema, f"schema {name} changed"
    assert spec == expected


def test_the_contract_covers_every_public_route():
    """A guard against an empty or truncated snapshot silently passing."""
    expected = json.loads(CONTRACT.read_text(encoding="utf-8"))
    operations = {(m.upper(), p) for p, ops in expected["paths"].items() for m in ops}
    assert len(operations) >= 15
    for required in [("POST", "/api/submissions"), ("POST", "/api/investigate"), ("GET", "/api/proposals"),
                     ("POST", "/api/proposals/{proposal_id}/decision"), ("GET", "/api/graph"),
                     ("DELETE", "/api/tokens/{token_id}"), ("GET", "/api/health")]:
        assert required in operations
