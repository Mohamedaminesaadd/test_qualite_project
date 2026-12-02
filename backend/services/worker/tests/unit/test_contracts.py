from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from aisec_worker.agents.registry import AGENTS
from aisec_worker.contracts.common import OwaspApiCategory
from aisec_worker.contracts.endpoint_review import (
    EndpointAnalysis,
    EndpointSpec,
    SecurityEvaluation,
)
from aisec_worker.crews.endpoint_review.service import load_endpoint

OUTPUT_MODELS: list[type[BaseModel]] = [
    EndpointAnalysis,
    SecurityEvaluation,
    *(definition.output_model for definition in AGENTS.values()),
]


def _walk(schema: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(schema, dict):
        found.append(schema)
        for value in schema.values():
            found.extend(_walk(value))
    elif isinstance(schema, list):
        for value in schema:
            found.extend(_walk(value))
    return found


@pytest.mark.parametrize("model", OUTPUT_MODELS, ids=lambda m: m.__name__)
def test_output_models_are_strict_schema_compatible(model: type[BaseModel]) -> None:
    """CrewAI sends output_pydantic models to Ollama as an OpenAI *strict* response_format."""
    strict = pytest.importorskip("openai.lib._pydantic").to_strict_json_schema
    schema = strict(model)  # raises on unsupported constructs
    for node in _walk(schema):
        if node.get("type") == "object":
            assert node.get("additionalProperties") is False, f"open object in {model.__name__}"
            assert set(node.get("required", [])) == set(node.get("properties", {})), (
                f"every property must be required in {model.__name__}"
            )
        assert "default" not in node, f"defaults are not allowed in strict mode ({model.__name__})"


@pytest.mark.parametrize("model", OUTPUT_MODELS, ids=lambda m: m.__name__)
def test_output_models_avoid_constructs_that_crash_ollama(model: type[BaseModel]) -> None:
    """A ``pattern`` in the response schema segfaults Ollama 0.16.2's grammar sampler.

    Verified: the EndpointAnalysis schema with ``pattern`` -> HTTP 500 "model runner has
    unexpectedly stopped" (SIGSEGV in common_sampler_csample); identical schema without
    ``pattern`` -> HTTP 200. ``format`` is excluded for the same reason (unsupported).
    """
    for node in _walk(model.model_json_schema()):
        assert "pattern" not in node, f"regex 'pattern' in {model.__name__} output schema"
        assert "format" not in node, f"'format' in {model.__name__} output schema"
        # llama.cpp refuses repetition bounds > 2000; Ollama 0.16.2 then segfaults (verified).
        for bound in ("maxLength", "maxItems"):
            assert node.get(bound, 0) <= 1500, f"{bound}={node[bound]} in {model.__name__}"


def test_extra_fields_are_rejected() -> None:
    data = {
        "method": "GET",
        "path": "/x",
        "purpose": "p",
        "authentication_required": False,
        "authentication_scheme": "none",
        "parameters": [],
        "sensitive_response_fields": [],
        "observations": ["o"],
        "unexpected": True,
    }
    with pytest.raises(ValidationError):
        EndpointAnalysis.model_validate(data)


def test_owasp_categories_are_the_2023_edition() -> None:
    assert len(OwaspApiCategory) == 10
    assert all(":2023 " in c.value for c in OwaspApiCategory)
    assert OwaspApiCategory.API1.code == "API1:2023"
    prompt = OwaspApiCategory.prompt_list()
    assert "API3:2023 Broken Object Property Level Authorization" in prompt
    # 2019's "Excessive Data Exposure" is anchored to its 2023 home (API3).
    assert "excessive data exposure" in OwaspApiCategory.API3.hint
    assert all(c.hint for c in OwaspApiCategory)


def test_bundled_sample_endpoint_loads() -> None:
    spec = load_endpoint()
    assert (spec.method, spec.path) == ("GET", "/api/Users/{id}")
    assert spec.path_parameters() == {"id"}
    assert spec.authentication.scheme == "bearer"


def test_prompt_json_is_bounded() -> None:
    spec = EndpointSpec.model_validate(
        {
            "method": "GET",
            "path": "/big",
            "authentication": {"scheme": "none"},
            "sample_response": {"status": 200, "body": {"blob": "x" * 50_000}},
        }
    )
    text = spec.to_prompt_json(max_chars=2000)
    assert len(text) <= 2000
    assert json.loads(text)["sample_response_note"] == "omitted: too large"
