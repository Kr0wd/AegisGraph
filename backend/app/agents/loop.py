from dataclasses import dataclass, field

from app.agents.llm import LLMClient, LLMError
from app.agents.tools import ToolError, ToolRegistry


@dataclass
class AgentResult:
    status: str  # done | max_iterations | error | truncated | refused
    text: str = ""
    iterations: int = 0
    tool_calls: list[tuple[str, dict, bool]] = field(default_factory=list)  # (name, args, is_error)
    error: str | None = None


def run_agent(
    llm: LLMClient, registry: ToolRegistry, prompt: str, system: str = "", max_iterations: int = 10
) -> AgentResult:
    messages: list[dict] = [{"role": "user", "content": prompt}]
    result = AgentResult(status="max_iterations")
    tools = registry.schemas()

    for i in range(1, max_iterations + 1):
        result.iterations = i
        try:
            resp = llm.complete(system=system, messages=messages, tools=tools)
        except LLMError as e:
            result.status, result.error = "error", str(e)
            return result

        result.text = resp.text
        if resp.stop_reason == "refusal":
            result.status = "refused"
            return result
        if resp.stop_reason == "max_tokens":
            result.status = "truncated"
            return result
        if not resp.tool_calls:
            result.status = "done"
            return result

        messages.append({"role": "assistant", "content": resp.content})
        results = []
        for call in resp.tool_calls:
            try:
                out, is_error = registry.execute(call.name, call.arguments), False
            except ToolError as e:
                out, is_error = str(e), True
            result.tool_calls.append((call.name, call.arguments, is_error))
            results.append({"type": "tool_result", "tool_use_id": call.id, "content": out, "is_error": is_error})
        messages.append({"role": "user", "content": results})  # all results in one message

    return result
