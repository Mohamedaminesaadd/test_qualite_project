"""Reading an agent's structured output inside a guardrail.

CrewAI (1.15.41) hands a guardrail ``TaskOutput.pydantic = None`` whenever the
agent's final answer is a string. That always happens after a tool loop, and
with any LLM that returns text rather than a parsed object. It converts only
after the guardrail passes, and keeps a ``TaskOutput`` returned by the
guardrail unchanged. So the guardrail parses ``raw`` itself and, on success,
attaches the validated model. No extra LLM "conversion" call is made, and no
retry can repeat side-effecting tool calls just to fix formatting.

No ``from __future__ import annotations`` here: CrewAI validates the guardrail's
return annotation with ``inspect.signature`` and needs a real ``tuple[bool, Any]``.
"""

import re
from collections.abc import Callable
from typing import Any, TypeVar

from crewai.tasks.task_output import TaskOutput
from pydantic import BaseModel, ValidationError

M = TypeVar("M", bound=BaseModel)

_FENCE = re.compile(r"^```[a-zA-Z]*\s*(.*?)\s*```$", re.DOTALL)


def parse_structured(result: TaskOutput, model: type[M]) -> tuple[M | None, str | None]:
    """Return ``(model_instance, None)`` or ``(None, feedback_for_the_agent)``."""
    if isinstance(result.pydantic, model):
        return result.pydantic, None
    raw = (result.raw or "").strip()
    fenced = _FENCE.match(raw)
    if fenced:
        raw = fenced.group(1)
    start, end = raw.find("{"), raw.rfind("}")
    if start == -1 or end <= start:
        return None, f"Return exactly one JSON object matching the {model.__name__} schema."
    try:
        return model.model_validate_json(raw[start : end + 1]), None
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or '(root)'}: {e['msg']}"
            for e in exc.errors()[:6]
        )
        return None, f"The JSON does not match the {model.__name__} schema: {problems}"


def accept(result: TaskOutput, value: BaseModel) -> tuple[bool, Any]:
    """Guardrail success: attach the validated model so CrewAI does no further conversion."""
    result.pydantic = value
    result.raw = value.model_dump_json()
    return True, result


Checker = Callable[[M], list[str]]


def structured_guardrail(
    model: type[M], check: Callable[[M], list[str]], name: str
) -> Callable[[TaskOutput], tuple[bool, Any]]:
    """Build a CrewAI guardrail: parse -> semantic checks -> accept or feedback."""

    def guardrail(result: TaskOutput) -> tuple[bool, Any]:
        value, problem = parse_structured(result, model)
        if value is None:
            return False, problem
        errors = check(value)
        if errors:
            return False, "Fix these problems and answer again: " + " ".join(errors)
        return accept(result, value)

    guardrail.__name__ = name
    return guardrail
