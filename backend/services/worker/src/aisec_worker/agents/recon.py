"""Agent 1: API Reconnaissance Agent (API Architecture Analyst).

Input   ``ReconInput``: one batch of an ``OpenAPIDigest`` (deterministically parsed,
        sanitised, server URLs removed).
Output  ``APIInventory``: endpoints with parameter semantics, field sensitivity,
        authentication.
Tools   none. The agent never fetches specs or touches the network.

Guardrail: every structural fact (refs, methods, paths, parameters, required
flags, effective security, field names) must match the digest exactly, so text
injected into an imported description cannot change what the platform believes
about the API. The LLM contributes only interpretation: semantics, sensitivity,
summaries.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from aisec_worker.agents.base import AgentDefinition, AgentRunner, PromptParts, toolkit_for
from aisec_worker.agents.tools.context import ToolContext
from aisec_worker.agents.untrusted import sanitize_text
from aisec_worker.contracts.recon import APIInventory, OpenAPIDigest, ReconInput
from aisec_worker.errors import AgentInputError

CLIENT_CONTROLLED = {"path", "query", "body"}
_MAX_DIGEST_CHARS = 14_000
_MAX_ERRORS = 8


def render(data: ReconInput) -> PromptParts:
    digest_json = data.digest.model_dump_json(
        exclude={"source_sha256", "warnings", "servers_ignored"}, exclude_none=True
    )
    if len(digest_json) > _MAX_DIGEST_CHARS:
        raise AgentInputError(
            f"Digest batch too large for one prompt ({len(digest_json)} chars)",
            hint="Lower RECON_BATCH_SIZE.",
        )
    return {}, {"source_name": sanitize_text(data.source_name, 100), "digest_json": digest_json}


def check(data: ReconInput, out: APIInventory, _extras: Mapping[str, Any]) -> list[str]:
    ops = {op.ref: op for op in data.digest.operations}
    errors: list[str] = []
    seen: set[str] = set()
    for ep in out.endpoints:
        op = ops.get(ep.ref)
        if op is None:
            errors.append(f"Endpoint {ep.ref} does not exist in the digest; remove it.")
            continue
        if ep.ref in seen:
            errors.append(f"Endpoint {ep.ref} is listed more than once.")
        seen.add(ep.ref)
        if (ep.method, ep.path) != (op.method, op.path):
            errors.append(f"{ep.ref} must be {op.method} {op.path}, not {ep.method} {ep.path}.")
        if ep.auth_required != bool(op.security):
            errors.append(
                f"{ep.ref}: auth_required must be {str(bool(op.security)).lower()} "
                f"(security in digest: {op.security or 'none'})."
            )
        if set(ep.auth_schemes) != set(op.security):
            errors.append(f"{ep.ref}: auth_schemes must be exactly {op.security}.")

        expected = {(p.name, p.location): p for p in op.parameters}
        got = {(p.name, p.location): p for p in ep.parameters}
        if missing := sorted(f"{n} ({loc})" for n, loc in expected.keys() - got.keys()):
            errors.append(f"{ep.ref}: missing parameters {', '.join(missing)}.")
        if extra := sorted(f"{n} ({loc})" for n, loc in got.keys() - expected.keys()):
            errors.append(f"{ep.ref}: parameters {', '.join(extra)} are not in the digest.")
        for key, param in got.items():
            if key in expected and param.required != expected[key].required:
                errors.append(
                    f"{ep.ref}: parameter {key[0]} required must be {expected[key].required}."
                )
            if param.location in CLIENT_CONTROLLED and not param.user_controlled:
                errors.append(
                    f"{ep.ref}: {param.location} parameter {param.name} is user_controlled."
                )

        request_names = {f.name for f in op.request_fields}
        if unknown := sorted({f.name for f in ep.request_fields} - request_names):
            errors.append(f"{ep.ref}: request fields {unknown} are not in the digest.")
        response_names = {f.name for f in op.response_fields}
        if unknown := sorted({f.name for f in ep.response_fields} - response_names):
            errors.append(f"{ep.ref}: response fields {unknown} are not in the digest.")

    if missing_refs := sorted(ops.keys() - seen):
        errors.append(f"Operations {', '.join(missing_refs)} are missing from the inventory.")
    return errors[:_MAX_ERRORS]


RECON: AgentDefinition[ReconInput, APIInventory] = AgentDefinition(
    key="recon",
    title="API Reconnaissance Agent",
    input_model=ReconInput,
    output_model=APIInventory,
    temperature=0.1,
    render=render,
    check=check,
    error_handling=(
        "Untrusted spec: rejected by the deterministic parser (size, format, YAML bombs, "
        "external $ref never fetched) -> UntrustedInputError before any LLM call.",
        "Oversized batch -> AgentInputError (lower RECON_BATCH_SIZE).",
        "Structural mismatch with the digest (invented/missing endpoint, wrong auth, missing "
        "parameter) -> guardrail feedback and bounded retry -> GuardrailRejectedError.",
        "LLM unavailable/missing model -> LLMConnectionError/ModelNotAvailableError (preflight).",
    ),
)


def run_recon(
    runner: AgentRunner,
    digest: OpenAPIDigest,
    *,
    source_name: str,
    batch_size: int | None = None,
    preflight: bool = True,
    tool_context: ToolContext | None = None,
) -> APIInventory:
    """Run the Recon agent over the digest in batches and merge deterministically."""
    size = batch_size or runner.settings.recon_batch_size
    endpoints = []
    observations: list[str] = []
    for index, batch in enumerate(digest.batches(size)):
        result = runner.run(
            RECON,
            ReconInput(source_name=source_name, digest=batch),
            tools=toolkit_for(RECON.key, tool_context),
            preflight=preflight and index == 0,
        )
        endpoints.extend(result.output.endpoints)
        observations.extend(o for o in result.output.observations if o not in observations)
    endpoints.sort(key=lambda e: int(e.ref[1:]))
    return APIInventory(endpoints=endpoints, observations=observations[:8])
