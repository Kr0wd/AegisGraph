import json

import httpx
import pytest
from pydantic import SecretStr

from app.agents.llm import LLMError, ToolCall
from app.agents.nvidia import URL, NvidiaClient
from app.config import settings

TOOLS = [{"name": "lookup", "description": "d", "input_schema": {"type": "object"}}]
CALL = {"id": "c1", "type": "function", "function": {"name": "lookup", "arguments": '{"ip": "1.1.1.1"}'}}


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setattr(settings, "nvidia_api_key", SecretStr("nvapi-test"))


def client(reply, seen=None):
    def handler(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        return reply(req) if callable(reply) else httpx.Response(200, json=reply)
    return NvidiaClient(client=httpx.Client(transport=httpx.MockTransport(handler)), model="m")


def choice(message, finish="stop"):
    return {"choices": [{"message": message, "finish_reason": finish}]}


def test_request_shape_and_text_reply():
    seen: list[httpx.Request] = []
    r = client(choice({"content": "hello"}), seen).complete(system="s", messages=[{"role": "user", "content": "x"}], tools=TOOLS)
    req, body = seen[0], json.loads(seen[0].content)
    assert str(req.url) == URL and req.headers["authorization"] == "Bearer nvapi-test"
    assert body["chat_template_kwargs"] == {"enable_thinking": False} and body["max_tokens"] == 4000 and body["model"] == "m"
    assert body["messages"] == [{"role": "system", "content": "s"}, {"role": "user", "content": "x"}]
    assert body["tools"] == [{"type": "function", "function": {"name": "lookup", "description": "d", "parameters": {"type": "object"}}}]
    assert r.text == "hello" and r.stop_reason == "end_turn" and r.tool_calls == []


def test_tool_call_reply_and_history_translation():
    r = client(choice({"content": None, "tool_calls": [CALL]}, "tool_calls")).complete(system="", messages=[], tools=TOOLS)
    assert r.tool_calls == [ToolCall("c1", "lookup", {"ip": "1.1.1.1"})] and r.stop_reason == "tool_use"
    assert r.content == [{"type": "tool_use", "id": "c1", "name": "lookup", "input": {"ip": "1.1.1.1"}}]

    seen: list[httpx.Request] = []
    history = [{"role": "user", "content": "x"}, {"role": "assistant", "content": r.content},
               {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "ok", "is_error": False}]}]
    client(choice({"content": "done"}), seen).complete(system="", messages=history, tools=[])
    body = json.loads(seen[0].content)
    assert body["messages"][1] == {"role": "assistant", "content": None, "tool_calls": [CALL]}
    assert body["messages"][2] == {"role": "tool", "tool_call_id": "c1", "content": "ok"} and "tools" not in body


def test_length_maps_to_max_tokens():
    assert client(choice({"content": "cut"}, "length")).complete(system="", messages=[], tools=[]).stop_reason == "max_tokens"


def _timeout(req):
    raise httpx.ConnectTimeout("slow")


@pytest.mark.parametrize("reply", [
    lambda req: httpx.Response(401, text="nvapi-test leaked?"),
    lambda req: httpx.Response(200, text="not json"),
    lambda req: httpx.Response(200, json={"choices": []}),
    lambda req: httpx.Response(200, json=choice({"tool_calls": [{"id": "c", "function": {"name": "n", "arguments": "{bad"}}]})),
    _timeout,
])
def test_failures_are_llm_errors_without_leaking_the_key(reply):
    with pytest.raises(LLMError) as e:
        client(reply).complete(system="", messages=[], tools=[])
    assert "nvapi" not in str(e.value)


def test_missing_key_is_llm_error(monkeypatch):
    monkeypatch.setattr(settings, "nvidia_api_key", SecretStr(""))
    with pytest.raises(LLMError, match="credentials"):
        client({}).complete(system="", messages=[], tools=[])
