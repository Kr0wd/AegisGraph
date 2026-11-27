import json

from app.agents.investigate import correlate, observe, report, triage
from app.agents.llm import LLMError, ToolCall
from app.graph.store import GraphStore, key_of
from app.models import CVE, Domain, FileHash, IPAddress, ThreatActor
from tests.test_agents import ScriptedLLM, final, tool_turn

ACTOR, DOM, IP = ThreatActor(value="Sample Actor"), Domain(value="evil.test"), IPAddress(value="203.0.113.7")
H, C = FileHash(value="d41d8cd98f00b204e9800998ecf8427e"), CVE(value="CVE-2021-44228")
LONE = IPAddress(value="198.51.100.9")
ABSENT = IPAddress(value="192.0.2.99")


def make_graph():
    g = GraphStore()
    for n in (ACTOR, DOM, IP, H, C, LONE):
        g.add_node(n)
    g.add_edge(key_of(ACTOR), "uses", key_of(DOM))
    g.add_edge(key_of(DOM), "resolves_to", key_of(IP))
    g.add_edge(key_of(H), "communicates_with", key_of(IP))
    g.add_edge(key_of(H), "exploits", key_of(C))
    return g


def ai(severity="high", cited=("E1",), **kw):
    return final(json.dumps({"severity": severity, "summary": "s", "rationale": "r", "cited_evidence": list(cited), **kw}))


def test_observe_is_deterministic_graph_data():
    o = observe(make_graph(), key_of(IP), max_hops=1)
    assert o.origin == "graph" and o.in_graph
    assert {(r.type, r.hops) for r in o.related} == {("domain", 1), ("hash", 1)}
    assert {(e.source, e.relation, e.target) for e in o.evidence} == {
        ("domain:evil.test", "resolves_to", "ip:203.0.113.7"),
        ("hash:d41d8cd98f00b204e9800998ecf8427e", "communicates_with", "ip:203.0.113.7"),
    }
    assert o.details["value"] == "203.0.113.7"
    assert observe(make_graph(), key_of(ABSENT), 1).in_graph is False


def test_triage_sorts_by_severity_and_skips_llm_for_unknown_indicators():
    llm = ScriptedLLM(ai("low"), ai("high"))  # only 2 LLM calls: ABSENT must not consume one
    out = triage(make_graph(), [IP, ABSENT, DOM], llm)
    assert [r.assessment.severity if r.assessment else None for r in out] == ["high", "low", None]
    assert out[2].observed.in_graph is False and "not found" in out[2].gaps[0]
    assert all(r.assessment.origin == "ai" and r.observed.origin == "graph" for r in out if r.assessment)
    assert len(llm.calls) == 2


def test_triage_drops_fabricated_citations_and_notes_isolated_indicator():
    out = triage(make_graph(), [IP, LONE], ScriptedLLM(ai(cited=("E1", "E99")), ai("unknown", cited=())))
    ip_report = next(r for r in out if r.observed.indicator.endswith("203.0.113.7"))
    assert ip_report.assessment.cited_evidence == ["E1"]
    assert any("E99" in g for g in ip_report.gaps)
    lone = next(r for r in out if r.observed.indicator.endswith("198.51.100.9"))
    assert "no relationships recorded for this indicator" in lone.gaps


def test_correlate_uses_graph_tools_and_survives_tool_failure():
    path_call = ToolCall("t1", "find_path", {"src_type": "actor", "src_value": "Sample Actor", "dst_type": "cve", "dst_value": "CVE-2021-44228"})
    bad_call = ToolCall("t2", "get_neighbors", {"type": "ip", "value": "10.9.9.9"})  # not in graph
    llm = ScriptedLLM(tool_turn(path_call, bad_call), ai("medium", cited=("E2",)))
    r = correlate(make_graph(), key_of(ACTOR), llm, max_hops=2)
    results = llm.calls[1]["messages"][-1]["content"]
    assert results[0]["is_error"] is False and "resolves_to" in results[0]["content"]
    assert results[1]["is_error"] is True
    assert r.assessment.severity == "medium"
    assert "1 tool call(s) failed" in r.gaps
    assert {n.type for n in r.observed.related} == {"domain", "ip"}


def test_report_happy_path_with_fenced_json():
    reply = final('```json\n{"severity": "high", "summary": "s", "rationale": "r", '
                  '"recommended_actions": ["block ip"], "cited_evidence": ["E1"]}\n```')
    r = report(make_graph(), key_of(IP), ScriptedLLM(reply))
    assert r.workflow == "report" and r.gaps == []
    assert r.assessment.recommended_actions == ["block ip"]
    assert r.assessment.cited_evidence == ["E1"]


def test_report_handles_bad_model_output_and_llm_failure():
    bad = report(make_graph(), key_of(IP), ScriptedLLM(final("I think it is bad")))
    assert bad.assessment is None and "unusable" in bad.gaps[0] and bad.observed.in_graph
    invalid = report(make_graph(), key_of(IP), ScriptedLLM(final('{"severity": "catastrophic"}')))
    assert invalid.assessment is None and "unusable" in invalid.gaps[0]
    down = report(make_graph(), key_of(IP), ScriptedLLM(LLMError("rate limited")))
    assert down.assessment is None and "error (rate limited)" in down.gaps[0]
    assert down.observed.evidence  # observed facts still delivered


def test_report_is_json_serializable():
    r = report(make_graph(), key_of(IP), ScriptedLLM(ai()))
    data = json.loads(r.model_dump_json())
    assert data["observed"]["origin"] == "graph" and data["assessment"]["origin"] == "ai"
