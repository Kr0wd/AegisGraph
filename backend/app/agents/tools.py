from collections.abc import Callable

from pydantic import BaseModel, ValidationError


class ToolError(Exception):
    """Unknown tool, invalid arguments, or the tool itself failed."""


class Tool:
    def __init__(self, name: str, description: str, args_model: type[BaseModel], handler: Callable[[BaseModel], str]):
        self.name, self.description, self.args_model, self.handler = name, description, args_model, handler

    def schema(self) -> dict:
        return {"name": self.name, "description": self.description, "input_schema": self.args_model.model_json_schema()}


class ToolRegistry:
    def __init__(self, tools: list[Tool] = ()) -> None:
        self._tools: dict[str, Tool] = {}
        for t in tools:
            self.register(t)

    def register(self, tool: Tool) -> None:
        if tool.name in self._tools:
            raise ValueError(f"duplicate tool: {tool.name}")
        self._tools[tool.name] = tool

    def schemas(self) -> list[dict]:
        return [t.schema() for t in self._tools.values()]

    def execute(self, name: str, arguments: dict) -> str:
        """Run a registered tool with validated arguments; any failure raises ToolError."""
        tool = self._tools.get(name)
        if tool is None:
            raise ToolError(f"unknown tool: {name!r}")
        try:
            args = tool.args_model.model_validate(arguments)
        except ValidationError as e:
            raise ToolError(f"invalid arguments for {name}: {e.errors(include_url=False, include_input=False)}") from e
        try:
            return str(tool.handler(args))
        except Exception as e:  # tool bugs must not crash the loop
            raise ToolError(f"tool {name} failed: {e}") from e
