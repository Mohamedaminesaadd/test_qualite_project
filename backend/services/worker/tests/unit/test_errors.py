"""The exception chains below mirror what crewai 1.15.41 actually raises (see errors.py)."""

from __future__ import annotations

import httpx
import openai
import pytest
from pydantic import BaseModel, ValidationError

from aisec_worker.errors import (
    CrewExecutionError,
    GuardrailRejectedError,
    LLMConnectionError,
    LLMServerError,
    LLMTimeoutError,
    ModelNotAvailableError,
    StructuredOutputError,
    classify_exception,
    iter_exception_chain,
)

_REQ = httpx.Request("POST", "http://localhost:11434/v1/chat/completions")


def _chain(outer: BaseException, inner: BaseException) -> BaseException:
    try:
        try:
            raise inner
        except BaseException as exc:
            raise outer from exc
    except BaseException as wrapped:
        return wrapped


def test_connection_refused_chain_maps_to_connection_error() -> None:
    inner = openai.APIConnectionError(request=_REQ)
    exc = _chain(ConnectionError("Failed to connect to OpenAI API: Connection error."), inner)
    err = classify_exception(exc)
    assert isinstance(err, LLMConnectionError)
    assert "ollama serve" in err.hint


def test_timeout_wins_over_connection_error() -> None:
    # APITimeoutError subclasses APIConnectionError; it must be reported as a timeout.
    exc = _chain(ConnectionError("wrapped"), openai.APITimeoutError(request=_REQ))
    assert isinstance(classify_exception(exc), LLMTimeoutError)


def test_model_not_found_maps_to_model_not_available() -> None:
    response = httpx.Response(404, request=_REQ, json={"error": {"message": "model not found"}})
    inner = openai.NotFoundError("model 'x' not found", response=response, body=None)
    exc = _chain(ValueError("Model x not found"), inner)
    assert isinstance(classify_exception(exc), ModelNotAvailableError)


def test_server_crash_maps_to_llm_server_error() -> None:
    # What Ollama returns when its model runner dies mid-generation.
    response = httpx.Response(500, request=_REQ, json={"error": {"message": "runner stopped"}})
    inner = openai.InternalServerError(
        "model runner has unexpectedly stopped", response=response, body=None
    )
    err = classify_exception(_chain(RuntimeError("agent failed"), inner))
    assert isinstance(err, LLMServerError)
    assert "journalctl" in err.hint


def test_guardrail_exhaustion_maps_to_guardrail_rejected() -> None:
    exc = Exception("Task failed guardrail validation after 2 retries. Last error: bad score")
    err = classify_exception(exc)
    assert isinstance(err, GuardrailRejectedError)
    assert isinstance(err, StructuredOutputError)


def test_pydantic_validation_maps_to_structured_output_error() -> None:
    class M(BaseModel):
        x: int

    with pytest.raises(ValidationError) as excinfo:
        M.model_validate({"x": "not-int"})
    exc = _chain(RuntimeError("conversion failed"), excinfo.value)
    assert isinstance(classify_exception(exc), StructuredOutputError)


def test_unknown_errors_map_to_crew_execution_error() -> None:
    err = classify_exception(RuntimeError("boom"))
    assert type(err) is CrewExecutionError
    assert "boom" in err.message


def test_platform_errors_pass_through_unchanged() -> None:
    original = ModelNotAvailableError("gone")
    assert classify_exception(_chain(RuntimeError("x"), original)) is original


def test_chain_iteration_is_cycle_safe() -> None:
    a, b = RuntimeError("a"), RuntimeError("b")
    a.__cause__, b.__cause__ = b, a
    assert len(list(iter_exception_chain(a))) == 2
