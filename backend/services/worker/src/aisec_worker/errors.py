"""Platform exception hierarchy and mapping of third-party failures onto it.

CrewAI surfaces provider failures as a mix of builtin exceptions wrapping the
OpenAI SDK / httpx exceptions (verified against crewai 1.15.41):

    Ollama down     -> ConnectionError  <- openai.APIConnectionError <- httpx.ConnectError
    model missing   -> ValueError       <- openai.NotFoundError (HTTP 404)
    guardrail spent -> Exception("Task failed guardrail validation after N retries. ...")

``classify_exception`` walks the whole ``__cause__``/``__context__`` chain so
callers get one stable, typed error with an actionable hint regardless of how
deeply the original failure was wrapped.
"""

from __future__ import annotations

import builtins
from collections.abc import Iterator
from typing import Any

import httpx
import openai
from pydantic import ValidationError


class AISecError(Exception):
    """Base class for all platform errors."""

    code: str = "aisec_error"
    default_hint: str = ""

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint if hint is not None else self.default_hint
        # Set by run_crew when a crew run fails, so callers can record what the failed run
        # consumed (LLM calls, tokens, time); empty otherwise.
        self.run_id: str | None = None
        self.run_models: list[str] = []
        self.run_metrics: dict[str, Any] = {}

    def __str__(self) -> str:
        return f"{self.message} (hint: {self.hint})" if self.hint else self.message


class ConfigurationError(AISecError):
    code = "configuration_error"
    default_hint = "Check your environment variables or .env file (see .env.example)."


class LLMProviderError(AISecError):
    code = "llm_provider_error"


class LLMConnectionError(LLMProviderError):
    code = "llm_unreachable"
    default_hint = "Is Ollama running? Start it with `ollama serve` and check OLLAMA_BASE_URL."


class LLMTimeoutError(LLMProviderError):
    code = "llm_timeout"
    default_hint = (
        "The model did not answer in time. On CPU-only hardware increase "
        "OLLAMA_REQUEST_TIMEOUT_S or choose a smaller model."
    )


class ModelNotAvailableError(LLMProviderError):
    code = "model_not_available"
    default_hint = (
        "Pull or provision the model (`ollama pull <model>` or "
        "`aisec-worker provision-model`) and check OLLAMA_MODEL."
    )


class LLMServerError(LLMProviderError):
    code = "llm_server_error"
    default_hint = (
        "The Ollama server failed while generating (HTTP 5xx). Check its logs "
        "(`journalctl -u ollama`); common causes are running out of memory or an "
        "unsupported JSON-schema construct in a response model."
    )


class ModelMisconfiguredError(LLMProviderError):
    code = "model_misconfigured"
    default_hint = "Run `aisec-worker provision-model` to create a correctly configured model."


class CrewExecutionError(AISecError):
    code = "crew_execution_error"


class StructuredOutputError(CrewExecutionError):
    code = "structured_output_error"
    default_hint = (
        "The model did not produce output matching the schema. Retry, lower the "
        "temperature, or use a more capable model."
    )


class GuardrailRejectedError(StructuredOutputError):
    code = "guardrail_rejected"
    default_hint = (
        "The model's output failed semantic validation on every retry. Inspect the "
        "logged guardrail errors; consider a more capable model."
    )


class AgentInputError(AISecError):
    code = "agent_input_error"
    default_hint = "The input handed to the agent does not match its input schema."


class PermissionViolationError(AISecError):
    """An agent or crew does not match its frozen security profile; nothing is executed."""

    code = "permission_violation"
    default_hint = (
        "Agents get capabilities only from aisec_worker/agents/permissions.py. Remove the "
        "extra tool/capability or change the profile through code review."
    )


class UntrustedInputError(AISecError):
    """An imported artefact (e.g. an OpenAPI description) was rejected by the safe parser."""

    code = "untrusted_input_rejected"
    default_hint = "Check the imported file: size, format, and structure limits apply."


class CatalogueError(AISecError):
    """The safe testing catalogue is missing, invalid or does not match its pinned hash."""

    code = "catalogue_error"
    default_hint = (
        "Check SAFE_CATALOGUE_PATH / SAFE_CATALOGUE_SHA256. Without a valid catalogue no "
        "test can be approved (fail closed)."
    )


class ExecutionServiceError(AISecError):
    code = "execution_service_error"
    default_hint = "The deterministic execution service rejected or failed the request."


class ExecutionServiceUnavailableError(ExecutionServiceError):
    code = "execution_service_unavailable"
    default_hint = "Is the execution gateway running? Check EXECUTION_SERVICE_URL."


class ExecutionNotAuthorizedError(ExecutionServiceError):
    """The service refused: scan not authorized, authorization expired/revoked, or bad signature."""

    code = "execution_not_authorized"
    default_hint = (
        "Execution requires an active target authorization and an approved plan. Nothing "
        "was sent to the target."
    )


def iter_exception_chain(exc: BaseException, limit: int = 20) -> Iterator[BaseException]:
    """Yield ``exc`` and every exception it was raised from (cause first, then context)."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen and len(seen) < limit:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def _is_guardrail_exhaustion(exc: BaseException) -> bool:
    text = str(exc)
    return text.startswith("Task failed") and "validation after" in text


def classify_exception(exc: BaseException) -> AISecError:
    """Map any exception raised during LLM/crew execution to a platform error.

    Order matters: ``openai.APITimeoutError`` is a subclass of
    ``openai.APIConnectionError``, so timeouts are checked first.
    """
    chain = list(iter_exception_chain(exc))

    for err in chain:
        if isinstance(err, AISecError):
            return err

    for err in chain:
        if isinstance(err, openai.APITimeoutError | httpx.TimeoutException | TimeoutError):
            return LLMTimeoutError(f"LLM request timed out: {err}")

    for err in chain:
        if isinstance(
            err,
            openai.APIConnectionError | httpx.ConnectError | builtins.ConnectionError,
        ):
            return LLMConnectionError(f"Cannot connect to the LLM provider: {err}")

    for err in chain:
        if isinstance(err, openai.NotFoundError):
            return ModelNotAvailableError(f"Model not found on the LLM provider: {err}")

    for err in chain:
        if isinstance(err, openai.InternalServerError):
            return LLMServerError(f"LLM server error: {err}")

    for err in chain:
        if _is_guardrail_exhaustion(err):
            return GuardrailRejectedError(str(err))

    for err in chain:
        if isinstance(err, ValidationError):
            return StructuredOutputError(f"Output failed schema validation: {err}")

    return CrewExecutionError(f"Crew execution failed: {type(exc).__name__}: {exc}")
