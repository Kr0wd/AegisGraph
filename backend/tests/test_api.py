import json
from types import SimpleNamespace as NS

import anthropic
import pytest
from fastapi.testclient import TestClient

from app.agents.claude import ClaudeClient
from app.agents.llm import LLMError
from app.api.deps import get_llm
from app.graph.store import GraphStore
from app.main import app
from tests.test_agents import ScriptedLLM, final

IP, DOM = "ip:203.0.113.7", "domain:evil.test"


def ai(severity="high", cited=("E1",)):
    return final(json.dumps({"severity": severity, "summary": "s", "rationale": "r", "cited_evidence": list(cited)}))


@pytest.fixture
def api():
    """Fresh graph per test; LLM replaced by a scripted mock (settable via api.llm)."""
    app.state.graph = GraphStore()
    holder = NS(llm=ScriptedLLM())
    app.dependency_overrides[get_llm] = lambda: holder.llm
    c = TestClient(app, raise_server_exceptions=False)
    c.llm = lambda *items: setattr(holder, "llm", ScriptedLLM(*items)) or holder.llm
    yield c
    app.dependency_overrides.clear()


def seed(api):
    r = api.post("/api/ingest", json={
        "indicators": [{"type": "ip", "value": "203.0.113.7"}, {"type": "domain", "value": "evil.test"}],
        "relationships": [{"source": DOM, "relation": "resolves_to", "target": IP}],
    })
    assert r.status_code == 200
    return r.json()


def test_health_reports_no_secrets(api):
    r = api.get("/api/health")
    assert r.status_code == 200 and set(r.json()) == {"status", "app", "env"}


def test_ingest_validates_and_reports_per_item(api):
    r = api.post("/api/ingest", json={
        "indicators": [{"type": "ip", "value": "203.0.113.7"}, {"type": "ip", "value": "203.0.113.7"},
                       {"type": "domain", "value": "Evil.TEST."}, {"type": "ip", "value": "999.1.1.1"}, {"type": "bogus"}],
        "relationships": [
            {"source": "domain:evil.test", "relation": "resolves_to", "target": IP},
            {"source": "domain:evil.test", "relation": "resolves_to", "target": IP},  # duplicate edge
            {"source": IP, "relation": "uses", "target": DOM},  # disallowed relationship
            {"source": "ip:198.51.100.1", "relation": "x", "target": IP},  # unknown node
            {"source": "nonsense", "relation": "x", "target": IP},  # malformed id
        ],
    })
    body = r.json()
    assert r.status_code == 200
    assert (body["indicators_added"], body["indicators_duplicate"]) == (2, 1)
    assert [e["index"] for e in body["indicators_rejected"]] == [3, 4]
    assert body["relationships_added"] == 1
    assert [e["index"] for e in body["relationships_rejected"]] == [2, 3, 4]


@pytest.mark.parametrize("payload", [{}, {"indicators": "x"}, {"indicators": [1]}, {"indicators": [], "relationships": [{"source": "a"}]}])
def test_ingest_request_validation(api, payload):
    r = api.post("/api/ingest", json=payload)
    assert r.status_code == 422 and "detail" in r.json()


def test_get_indicator(api):
    seed(api)
    r = api.get("/api/indicators/ip:203.0.113.7")
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == IP and body["indicator"]["value"] == "203.0.113.7"
    assert body["relationships"] == [{"source": DOM, "relation": "resolves_to", "target": IP}]
    assert api.get("/api/indicators/domain:Evil.Test").json()["id"] == DOM  # id is normalized


def test_get_indicator_errors(api):
    assert api.get("/api/indicators/ip:198.51.100.1").status_code == 404
    assert api.get("/api/indicators/nonsense").status_code == 422
    assert api.get("/api/indicators/ip:999.1.1.1").status_code == 422
    assert "detail" in api.get("/api/indicators/ip:999.1.1.1").json()


def test_investigate_report(api):
    seed(api)
    api.llm(ai())
    r = api.post("/api/investigate", json={"indicators": [IP]})
    body = r.json()
    assert r.status_code == 200 and body["workflow"] == "report"
    rep = body["reports"][0]
    assert rep["observed"]["origin"] == "graph" and rep["assessment"]["origin"] == "ai"
    assert rep["assessment"]["cited_evidence"] == ["E1"]


def test_investigate_triage_orders_and_handles_missing(api):
    seed(api)
    llm = api.llm(ai("low"), ai("high"))
    r = api.post("/api/investigate", json={"workflow": "triage", "indicators": [IP, "ip:192.0.2.99", DOM]})
    reps = r.json()["reports"]
    assert [x["assessment"]["severity"] if x["assessment"] else None for x in reps] == ["high", "low", None]
    assert reps[2]["observed"]["in_graph"] is False
    assert len(llm.calls) == 2


def test_investigate_correlate_passes_max_hops(api):
    seed(api)
    api.llm(ai("medium"))
    r = api.post("/api/investigate", json={"workflow": "correlate", "indicators": [IP], "max_hops": 1})
    assert r.json()["reports"][0]["workflow"] == "correlation"


def test_investigate_llm_failure_is_reported_not_raised(api):
    seed(api)
    api.llm(LLMError("rate limited"))
    r = api.post("/api/investigate", json={"indicators": [IP]})
    rep = r.json()["reports"][0]
    assert r.status_code == 200 and rep["assessment"] is None
    assert rep["observed"]["evidence"] and "error" in rep["gaps"][0]


@pytest.mark.parametrize("payload", [
    {"indicators": []}, {"indicators": [IP], "workflow": "delete"}, {"indicators": [IP], "max_hops": 9},
    {"indicators": ["nonsense"]}, {"indicators": ["ip:999.1.1.1"]}, {"indicators": [IP] * 21}, {},
])
def test_investigate_request_validation(api, payload):
    r = api.post("/api/investigate", json=payload)
    assert r.status_code == 422 and "detail" in r.json()


def test_unexpected_error_is_generic_500(api):
    class Boom:
        def complete(self, **kw):
            raise RuntimeError("sk-ant-secret-key-leak")

    seed(api)
    app.dependency_overrides[get_llm] = lambda: Boom()
    r = api.post("/api/investigate", json={"indicators": [IP]})
    assert r.status_code == 500 and r.json() == {"detail": "Internal server error"}
    assert "sk-ant" not in r.text


def test_claude_adapter_reports_missing_credentials_as_llm_error():
    class NoAuth:
        def create(self, **kw):
            raise TypeError("Could not resolve authentication method. Expected one of api_key, ...")

    with pytest.raises(LLMError, match="not configured"):
        ClaudeClient(client=NS(beta=NS(messages=NoAuth()))).complete(system="", messages=[], tools=[])
    unrelated = NS(beta=NS(messages=NS(create=lambda **kw: (_ for _ in ()).throw(TypeError("bug")))))
    with pytest.raises(TypeError):
        ClaudeClient(client=unrelated).complete(system="", messages=[], tools=[])

def test_graph_snapshot(api):
    assert api.get("/api/graph").json() == {"nodes": [], "edges": []}
    seed(api)
    body = api.get("/api/graph").json()
    assert {n["id"] for n in body["nodes"]} == {IP, DOM}
    assert body["edges"] == [{"source": DOM, "relation": "resolves_to", "target": IP}]

