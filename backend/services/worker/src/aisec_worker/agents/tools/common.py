"""Base class for the read-only specialised tools (CrewAI ``BaseTool`` conventions).

Every ``ContextTool``:

* declares ``name``, ``description``, a strict Pydantic ``args_schema``
  (``extra="forbid"``, bounded strings, enums or patterns for identifiers) and
  an ``output_model``;
* is issued to one agent (``owner_key``) and bound to one ``ToolContext``;
* re-validates its arguments, re-checks the lab authorization and its call
  budget before doing anything, and logs every call (tool, owner, scan,
  outcome, duration; never argument *values* that may contain payloads);
* returns a JSON envelope ``{"ok": true, "data": ...}`` or
  ``{"ok": false, "error": {"code", "message"}}``. Errors are returned, not
  raised, so the agent can correct its call; nothing is retried behind its back.

Use ``invoke`` for typed access from code and tests; CrewAI calls ``_run``.
"""

from __future__ import annotations

import time
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, PrivateAttr, ValidationError

from aisec_worker.agents.tools.base import ScanBoundTool
from aisec_worker.agents.tools.context import ToolContext, ToolFailure
from aisec_worker.errors import AISecError
from aisec_worker.logging_setup import get_logger

log = get_logger("aisec.tools")


class ToolError(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str
    message: str


class ToolOutcome(BaseModel):
    """``data`` is typed ``Any`` on purpose: Pydantic v2 serialises a field declared as a
    base model using the *base* schema (dropping subclass fields); ``Any`` serialises by
    the runtime type, so every tool's output model is emitted in full."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: bool
    tool: str
    data: Any = None
    error: ToolError | None = None


class ToolArgs(BaseModel):
    """Base for tool argument schemas: unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def _validation_message(exc: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(p) for p in e['loc']) or 'arguments'}: {e['msg']}" for e in exc.errors()[:5]
    )


class ContextTool(ScanBoundTool):
    output_model: ClassVar[type[BaseModel]]
    _ctx: ToolContext = PrivateAttr()

    def bind(self, ctx: ToolContext) -> ContextTool:
        self._ctx = ctx
        return self

    @property
    def context(self) -> ToolContext:
        try:
            return self._ctx
        except AttributeError as exc:  # pragma: no cover - programming error
            raise RuntimeError(f"tool {self.name} is not bound to a ToolContext") from exc

    # Subclasses implement this; it receives validated arguments.
    def execute(self, args: Any) -> BaseModel:  # pragma: no cover - abstract
        raise NotImplementedError

    def invoke(self, arguments: BaseModel | dict[str, Any]) -> ToolOutcome:
        payload = arguments.model_dump() if isinstance(arguments, BaseModel) else dict(arguments)
        return self._call(payload)

    def _run(self, **kwargs: Any) -> str:
        return self._call(kwargs).model_dump_json(exclude_none=True)

    def _call(self, kwargs: dict[str, Any]) -> ToolOutcome:
        ctx = self.context
        start = time.perf_counter()
        code = "ok"
        try:
            args = self.args_schema.model_validate(kwargs)
            ctx.before_call(self.name)
            data = self.execute(args)
            outcome: ToolOutcome = ToolOutcome(ok=True, tool=self.name, data=data)
        except ValidationError as exc:
            code = "invalid_input"
            outcome = self._failure(code, _validation_message(exc))
        except ToolFailure as exc:
            code = exc.code
            outcome = self._failure(code, exc.message)
        except AISecError as exc:
            code = exc.code
            outcome = self._failure(code, exc.message)
        except Exception as exc:  # never leak internals to the model
            code = "internal_error"
            log.exception("tool.internal_error", tool=self.name, owner=self.owner_key)
            outcome = self._failure(code, f"internal error in {self.name} ({type(exc).__name__})")
        duration_ms = round((time.perf_counter() - start) * 1000, 1)
        log_method = log.info if code == "ok" else log.warning
        log_method(
            "tool.call",
            tool=self.name,
            owner=self.owner_key,
            scan_id=ctx.scope.scan_id,
            outcome=code,
            duration_ms=duration_ms,
            arg_names=sorted(kwargs),
        )
        return outcome

    def _failure(self, code: str, message: str) -> ToolOutcome:
        return ToolOutcome(
            ok=False, tool=self.name, error=ToolError(code=code, message=message[:500])
        )
