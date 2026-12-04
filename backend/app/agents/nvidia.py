import json

import httpx

from app.agents.llm import LLMError, LLMResponse, ToolCall
from app.config import settings

URL = "https://integrate.api.nvidia.com/v1/chat/completions"
_STOP = {"stop": "end_turn", "tool_calls": "tool_use", "length": "max_tokens", "content_filter": "refusal"}


class NvidiaClient:
    """LLMClient for NVIDIA NIM's OpenAI-compatible chat API.

    The agent loop keeps history in Anthropic block shape (text / tool_use / tool_result); this adapter
    translates it to OpenAI messages on the way out and builds the same blocks from the reply.
    """

    def __init__(self, client: httpx.Client | None = None, model: str | None = None, max_tokens: int = 4000):
        self._client = client or httpx.Client(timeout=60)
        self._model = model or settings.nvidia_model
        self._max_tokens = max_tokens

    def complete(self, *, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        key = settings.nvidia_api_key.get_secret_value()
        if not key:
            raise LLMError("LLM credentials are not configured")
        body = {"model": self._model, "max_tokens": self._max_tokens, "temperature": 0,
                "chat_template_kwargs": {"enable_thinking": False},  # reasoning tokens would eat max_tokens
                "messages": _to_openai(system, messages)}
        if tools:
            body["tools"] = [{"type": "function", "function": {"name": t["name"], "description": t.get("description", ""),
                                                               "parameters": t["input_schema"]}} for t in tools]
        try:
            r = self._client.post(URL, json=body, headers={"Authorization": f"Bearer {key}"})
            r.raise_for_status()
            choice = r.json()["choices"][0]
            msg = choice["message"]
            calls = [ToolCall(c["id"], c["function"]["name"], json.loads(c["function"]["arguments"] or "{}"))
                     for c in msg.get("tool_calls") or []]
        except httpx.HTTPStatusError as e:  # never echo the body or request: it can hold the key's context
            raise LLMError(f"NVIDIA NIM HTTP {e.response.status_code}") from e
        except httpx.HTTPError as e:
            raise LLMError(f"NVIDIA NIM {type(e).__name__}") from e
        except (KeyError, IndexError, TypeError, ValueError) as e:  # ValueError covers bad JSON
            raise LLMError("NVIDIA NIM returned a malformed response") from e

        text = msg.get("content") or ""
        blocks = ([{"type": "text", "text": text}] if text else []) + [
            {"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments} for c in calls]
        stop = "tool_use" if calls else _STOP.get(choice.get("finish_reason"), "end_turn")
        return LLMResponse(content=blocks, text=text, tool_calls=calls, stop_reason=stop)


def _to_openai(system: str, messages: list[dict]) -> list[dict]:
    out = [{"role": "system", "content": system}] if system else []
    for m in messages:
        content = m["content"]
        if isinstance(content, str):
            out.append({"role": m["role"], "content": content})
        elif m["role"] == "assistant":
            text = "".join(b["text"] for b in content if b["type"] == "text")
            calls = [{"id": b["id"], "type": "function", "function": {"name": b["name"], "arguments": json.dumps(b["input"])}}
                     for b in content if b["type"] == "tool_use"]
            out.append({"role": "assistant", "content": text or None, **({"tool_calls": calls} if calls else {})})
        else:  # user turn made of tool_result blocks: one OpenAI "tool" message each
            out += [{"role": "tool", "tool_call_id": b["tool_use_id"], "content": str(b["content"])} for b in content]
    return out
