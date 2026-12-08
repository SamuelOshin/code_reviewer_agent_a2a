"""The one interface the application uses for LLM calls."""

from collections.abc import Callable, Sequence
from typing import Any, Protocol, TypeVar, runtime_checkable

from app.llm.errors import LLMConfigurationError
from app.llm.types import LLMResult, ModelCapabilities, Role

T = TypeVar("T")
F = TypeVar("F", bound=Callable[..., Any])

READ_ONLY_TOOL_ATTR = "read_only"


@runtime_checkable
class ReadOnlyTool(Protocol):
    """Contract for read-only tool callables exposed to LLM agents (`P2-06`)."""

    read_only: bool

    def __call__(self, *args: Any, **kwargs: Any) -> Any: ...


def read_only_tool(func: F) -> F:
    """Mark a tool callable as read-only so `LLMClient.generate` may expose it."""
    setattr(func, READ_ONLY_TOOL_ATTR, True)
    return func


def is_read_only_tool(tool: Any) -> bool:
    """Return True only when `tool` is callable and explicitly marked `read_only=True`."""
    return callable(tool) and getattr(tool, READ_ONLY_TOOL_ATTR, False) is True


def validate_read_only_tools(tools: Sequence[Callable[..., Any]]) -> None:
    """Reject any tool callable not explicitly marked read-only (`P2-06`).

    Prevents future specialist agents (`P3-03`) from accidentally exposing
    state-mutating or destructive tools to an LLM over untrusted PR input.
    """
    rejected = [
        getattr(tool, "__name__", type(tool).__name__)
        for tool in tools
        if not is_read_only_tool(tool)
    ]
    if rejected:
        names = ", ".join(rejected)
        raise LLMConfigurationError(
            f"Refusing to expose non-read-only tool(s) to the model: {names}. "
            "Mark read-only tools with @read_only_tool (read_only=True)."
        )


class LLMClient(Protocol):
    """Ask a configured model for text or a typed result.

    `output_type=str` returns free text. Any Pydantic model or type (for example
    `list[Finding]`) returns a validated instance: native schema output where the
    model supports it, otherwise a tool or prompted fallback that is validated and
    retried once. If it still fails, `LLMOutputError` is raised.

    `tools` are plain Python callables the model may call. Every tool passed in
    `tools` MUST be explicitly marked read-only (`@read_only_tool` / `read_only=True`),
    or `LLMConfigurationError` is raised before calling the model. Their signature
    and docstring become the tool schema.

    Every provider failure is raised as one of the types in `app.llm.errors`.
    """

    async def generate(
        self,
        role: Role,
        prompt: str,
        *,
        instructions: str | None = None,
        output_type: type[T] = str,
        tools: Sequence[Callable[..., Any]] = (),
    ) -> LLMResult[T]: ...

    def capabilities(self, role: Role) -> ModelCapabilities: ...

    def require(
        self, role: Role, *, tools: bool = False, native_structured_output: bool = False
    ) -> None: ...

    def model_name(self, role: Role) -> str: ...
