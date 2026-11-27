from dataclasses import dataclass, field
from typing import Any, Protocol


class LLMError(Exception):
    """The LLM provider call failed (network, auth, rate limit, server error)."""


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    content: Any  # provider-native assistant content; appended to history unchanged
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = "end_turn"  # end_turn | tool_use | max_tokens | refusal | ...


class LLMClient(Protocol):
    def complete(self, *, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        """One model turn. `tools` are {name, description, input_schema} dicts. Raise LLMError on failure."""
        ...
