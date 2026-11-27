import anthropic

from app.agents.llm import LLMError, LLMResponse, ToolCall
from app.config import settings


class ClaudeClient:
    """LLMClient backed by the Anthropic Messages API.

    Credentials come from the SDK's standard resolution (ANTHROPIC_API_KEY, etc.).
    """

    def __init__(self, client: anthropic.Anthropic | None = None, model: str | None = None, max_tokens: int | None = None):
        self._client = client or anthropic.Anthropic()
        self._model = model or settings.anthropic_model
        self._max_tokens = max_tokens or settings.anthropic_max_tokens

    def complete(self, *, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        kwargs = {"model": self._model, "max_tokens": self._max_tokens, "messages": messages,
                  "betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
        if system:
            kwargs["system"] = system
        if tools:
            kwargs["tools"] = tools
        try:
            resp = self._client.beta.messages.create(**kwargs)
        except anthropic.APIError as e:
            raise LLMError(f"{type(e).__name__}: {e}") from e
        except TypeError as e:  # SDK raises TypeError when no credentials can be resolved
            if "authentication" not in str(e):
                raise
            raise LLMError("LLM credentials are not configured") from e

        text = "".join(b.text for b in resp.content if b.type == "text")
        calls = [ToolCall(b.id, b.name, dict(b.input)) for b in resp.content if b.type == "tool_use"]
        return LLMResponse(content=resp.content, text=text, tool_calls=calls, stop_reason=resp.stop_reason or "end_turn")
