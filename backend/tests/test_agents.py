from types import SimpleNamespace as NS

import anthropic
import pytest
from pydantic import BaseModel

from app.agents.claude import ClaudeClient
from app.agents.llm import LLMError, LLMResponse, ToolCall
from app.agents.loop import run_agent
from app.agents.tools import Tool, ToolError, ToolRegistry


class Args(BaseModel):
    ip: str
    limit: int = 5


class ScriptedLLM:
    """Mock LLMClient: returns queued responses (or raises queued exceptions)."""

    def __init__(self, *items):
        self.items, self.calls = list(items), []

    def complete(self, *, system, messages, tools):
        self.calls.append({"system": system, "messages": list(messages), "tools": tools})
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def tool_turn(*calls):
    return LLMResponse(content=[f"tu:{c.name}" for c in calls], text="", tool_calls=list(calls), stop_reason="tool_use")


def final(text="ok"):
    return LLMResponse(content=[text], text=text)


@pytest.fixture
def registry():
    return ToolRegistry([Tool("lookup", "Look up an IP", Args, lambda a: f"{a.ip}:{a.limit}")])


def test_registry_schema_and_execute(registry):
    s = registry.schemas()[0]
    assert s["name"] == "lookup" and "ip" in s["input_schema"]["properties"]
    assert registry.execute("lookup", {"ip": "1.1.1.1"}) == "1.1.1.1:5"


def test_registry_rejects_unknown_invalid_and_failing(registry):
    with pytest.raises(ToolError, match="unknown tool"):
        registry.execute("rm_rf", {})
    with pytest.raises(ToolError, match="invalid arguments"):
        registry.execute("lookup", {"ip": "1.1.1.1", "limit": "many"})
    with pytest.raises(ToolError, match="invalid arguments"):
        registry.execute("lookup", {})
    boom = ToolRegistry([Tool("b", "d", Args, lambda a: 1 / 0)])
    with pytest.raises(ToolError, match="failed"):
        boom.execute("b", {"ip": "x"})


def test_duplicate_tool_registration(registry):
    with pytest.raises(ValueError):
        registry.register(Tool("lookup", "d", Args, lambda a: ""))


def test_loop_runs_tool_then_finishes(registry):
    llm = ScriptedLLM(tool_turn(ToolCall("t1", "lookup", {"ip": "1.1.1.1"})), final("done"))
    r = run_agent(llm, registry, "go", system="sys")
    assert (r.status, r.text, r.iterations) == ("done", "done", 2)
    assert r.tool_calls == [("lookup", {"ip": "1.1.1.1"}, False)]
    second = llm.calls[1]["messages"]
    assert second[-1] == {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t1", "content": "1.1.1.1:5", "is_error": False}]}
    assert llm.calls[0]["system"] == "sys" and llm.calls[0]["tools"] == registry.schemas()


def test_parallel_tool_results_in_one_message(registry):
    llm = ScriptedLLM(
        tool_turn(ToolCall("a", "lookup", {"ip": "1.1.1.1"}), ToolCall("b", "lookup", {"ip": "2.2.2.2"})), final())
    run_agent(llm, registry, "go")
    last = llm.calls[1]["messages"][-1]
    assert [c["tool_use_id"] for c in last["content"]] == ["a", "b"]


def test_invalid_tool_calls_reported_to_model_not_executed(registry):
    llm = ScriptedLLM(
        tool_turn(ToolCall("a", "delete_all", {}), ToolCall("b", "lookup", {"ip": 1, "limit": "x"})), final("recovered"))
    r = run_agent(llm, registry, "go")
    assert r.status == "done"
    results = llm.calls[1]["messages"][-1]["content"]
    assert all(x["is_error"] for x in results)
    assert "unknown tool" in results[0]["content"] and "invalid arguments" in results[1]["content"]
    assert [c[2] for c in r.tool_calls] == [True, True]


def test_iteration_limit(registry):
    llm = ScriptedLLM(*[tool_turn(ToolCall(f"t{i}", "lookup", {"ip": "1.1.1.1"})) for i in range(5)])
    r = run_agent(llm, registry, "go", max_iterations=3)
    assert (r.status, r.iterations) == ("max_iterations", 3)
    assert len(llm.calls) == 3


def test_llm_error_returns_error_result(registry):
    r = run_agent(ScriptedLLM(LLMError("rate limited")), registry, "go")
    assert (r.status, r.error) == ("error", "rate limited")


@pytest.mark.parametrize("reason,status", [("max_tokens", "truncated"), ("refusal", "refused")])
def test_terminal_stop_reasons(registry, reason, status):
    r = run_agent(ScriptedLLM(LLMResponse(content=[], text="", stop_reason=reason)), registry, "go")
    assert r.status == status


# --- Claude adapter, with a fake SDK client (no network, no API key) ---

class FakeMessages:
    def __init__(self, result):
        self.result, self.kwargs = result, None

    def create(self, **kwargs):
        self.kwargs = kwargs
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def fake_sdk(result):
    msgs = FakeMessages(result)
    return NS(beta=NS(messages=msgs)), msgs


def test_claude_adapter_parses_response():
    content = [NS(type="text", text="hi "), NS(type="tool_use", id="t1", name="lookup", input={"ip": "1.1.1.1"})]
    sdk, msgs = fake_sdk(NS(content=content, stop_reason="tool_use"))
    r = ClaudeClient(client=sdk, model="m", max_tokens=10).complete(
        system="s", messages=[{"role": "user", "content": "x"}], tools=[{"name": "lookup"}])
    assert r.text == "hi " and r.stop_reason == "tool_use" and r.content is content
    assert r.tool_calls == [ToolCall("t1", "lookup", {"ip": "1.1.1.1"})]
    assert msgs.kwargs["model"] == "m" and msgs.kwargs["system"] == "s" and msgs.kwargs["tools"] == [{"name": "lookup"}]


def test_claude_adapter_omits_empty_system_and_tools():
    sdk, msgs = fake_sdk(NS(content=[], stop_reason="end_turn"))
    ClaudeClient(client=sdk).complete(system="", messages=[], tools=[])
    assert "system" not in msgs.kwargs and "tools" not in msgs.kwargs


def test_claude_adapter_wraps_api_errors():
    sdk, _ = fake_sdk(anthropic.APIError("boom", request=None, body=None))
    with pytest.raises(LLMError, match="boom"):
        ClaudeClient(client=sdk).complete(system="", messages=[], tools=[])
