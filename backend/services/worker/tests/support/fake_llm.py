"""A scripted CrewAI LLM: drives real Agent/Task/Crew execution without Ollama.

Each script item is one LLM response:
* ``str``: a final answer (usually JSON);
* ``list`` of tool calls built with ``tool_call(...)``: native function calling;
* ``callable(llm) -> str | list``: computed at call time (e.g. from service state).

Every call's messages are recorded, so tests can assert on prompts and on the
guardrail feedback CrewAI sends back.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

from crewai.llms.base_llm import BaseLLM

from aisec_worker.llm.base import HealthCheck, HealthReport, HealthStatus, LLMProvider


def tool_call(name: str, **arguments: Any) -> SimpleNamespace:
    return SimpleNamespace(
        id=f"call_{name}",
        type="function",
        function=SimpleNamespace(name=name, arguments=json.dumps(arguments)),
    )


class ScriptedLLM(BaseLLM):
    script: list[Any] = []
    calls: list[dict[str, Any]] = []
    # Used when the script is empty: responder(prompt, tool_names) -> str | list[tool calls]
    responder: Any = None

    def call(  # type: ignore[override]
        self,
        messages: Any,
        tools: Any = None,
        callbacks: Any = None,
        available_functions: Any = None,
        from_task: Any = None,
        from_agent: Any = None,
        response_model: Any = None,
    ) -> Any:
        text = (
            messages
            if isinstance(messages, str)
            else "\n".join(str(m.get("content", "")) for m in messages)
        )
        self.calls.append(
            {
                "prompt": text,
                "tools": [t.get("function", {}).get("name") for t in (tools or [])],
                "response_model": getattr(response_model, "__name__", None),
            }
        )
        if not self.script:
            if self.responder is not None:
                return self.responder(text, self.calls[-1]["tools"])
            raise AssertionError("ScriptedLLM script exhausted")
        item = self.script.pop(0)
        return item(self) if callable(item) else item

    # CrewAI copies LLM objects in some paths (e.g. guardrail retries, output conversion).
    # All copies must share one script and one call log, as a real client shares one server.
    def __copy__(self) -> ScriptedLLM:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> ScriptedLLM:
        return self

    def model_copy(self, *, update: Any = None, deep: bool = False) -> ScriptedLLM:  # type: ignore[override]
        return self

    def supports_function_calling(self) -> bool:
        return True

    def supports_stop_words(self) -> bool:
        return False

    def get_context_window_size(self) -> int:
        return 8192

    @property
    def prompts(self) -> list[str]:
        return [c["prompt"] for c in self.calls]


class ScriptedProvider(LLMProvider):
    """LLMProvider that always hands out the same ScriptedLLM and reports healthy."""

    name = "scripted"

    def __init__(self, llm: ScriptedLLM) -> None:
        self.llm = llm
        self.created: list[tuple[str, float | None]] = []

    def create_llm(self, model: str, *, temperature: float | None = None) -> ScriptedLLM:
        self.created.append((model, temperature))
        return self.llm

    def list_models(self) -> list[str]:
        return ["scripted:test"]

    def health_check(self, model: str, *, deep: bool = False) -> HealthReport:
        ok = HealthCheck(name="reachable", ok=True, severity=HealthStatus.UNHEALTHY, detail="fake")
        return HealthReport.from_checks(provider=self.name, base_url="-", model=model, checks=[ok])
