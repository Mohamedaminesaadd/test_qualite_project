"""Command-line entry point: ``aisec-worker <command>``.

Commands
    health            Check Ollama connectivity, model availability, context window.
    provision-model   Create a derived Ollama model with the required context window.
    config            Print the effective (non-secret) configuration.
    demo              Run the two-agent endpoint-review demonstration.

Exit codes
    0 success / healthy (or degraded)   2 configuration error
    1 unhealthy / unexpected error      3 LLM unavailable      4 crew / output error
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from aisec_worker.config import OllamaSettings, Settings, load_settings
from aisec_worker.errors import (
    AgentInputError,
    AISecError,
    ConfigurationError,
    CrewExecutionError,
    LLMProviderError,
    PermissionViolationError,
)
from aisec_worker.llm.base import HealthReport, HealthStatus
from aisec_worker.logging_setup import configure_logging, get_logger

EXIT_OK, EXIT_ERROR, EXIT_CONFIG, EXIT_LLM, EXIT_CREW = 0, 1, 2, 3, 4

_STATUS_MARK = {True: "PASS", False: "FAIL"}


def _out(text: str = "") -> None:
    sys.stdout.write(text + "\n")


# -- health -------------------------------------------------------------------------------------


def _print_report(report: HealthReport) -> None:
    _out(f"Provider : {report.provider}  ({report.base_url})")
    _out(f"Model    : {report.model}")
    _out(f"Status   : {report.status.value.upper()}")
    for check in report.checks:
        mark = (
            _STATUS_MARK[check.ok]
            if check.ok or check.severity is HealthStatus.UNHEALTHY
            else "WARN"
        )
        latency = f" [{check.latency_ms:.0f} ms]" if check.latency_ms is not None else ""
        _out(f"  {mark:4}  {check.name:<16} {check.detail}{latency}")


def cmd_health(args: argparse.Namespace, settings: Settings) -> int:
    from aisec_worker.llm.factory import LLMFactory

    factory = LLMFactory.from_settings(settings)
    # "__default__" has no override, so it resolves to OLLAMA_MODEL; overrides add their models.
    keys = ["__default__", *settings.ollama.agent_models]
    try:
        reports = factory.health_check(keys, deep=args.deep)
    finally:
        factory.provider.close()
    if args.json:
        _out(json.dumps([r.model_dump(mode="json") for r in reports], indent=2))
    else:
        for report in reports:
            _print_report(report)
    return EXIT_ERROR if any(r.status is HealthStatus.UNHEALTHY for r in reports) else EXIT_OK


# -- provision-model ----------------------------------------------------------------------------


def cmd_provision_model(args: argparse.Namespace) -> int:
    from aisec_worker.llm.ollama import OllamaProvider, derived_model_name

    ollama = OllamaSettings(model=args.base)  # base_url etc. still come from the environment
    num_ctx = args.num_ctx or ollama.num_ctx
    name = args.name or derived_model_name(args.base, num_ctx)
    provider = OllamaProvider(ollama)
    try:
        provider.provision_model(base=args.base, name=name, num_ctx=num_ctx)
    finally:
        provider.close()
    _out(f"Created {name} from {args.base} with num_ctx={num_ctx} (shares the base weights).")
    _out("Use it by setting in your .env:")
    _out(f"  OLLAMA_MODEL={name}")
    _out(f"  OLLAMA_NUM_CTX={num_ctx}")
    return EXIT_OK


# -- config -------------------------------------------------------------------------------------


def cmd_config(settings: Settings) -> int:
    _out(json.dumps(settings.model_dump(mode="json"), indent=2))
    return EXIT_OK


# -- demo ---------------------------------------------------------------------------------------


def _print_review(result: object) -> None:
    from aisec_worker.contracts.endpoint_review import EndpointReviewResult

    assert isinstance(result, EndpointReviewResult)
    a, e = result.analysis, result.evaluation
    _out("=" * 78)
    _out(f"ENDPOINT REVIEW  {a.method} {a.path}")
    _out("=" * 78)
    _out("\n[Agent 1: API Analyst]")
    _out(f"  Purpose        : {a.purpose}")
    _out(
        f"  Authentication : required={a.authentication_required} scheme={a.authentication_scheme}"
    )
    for p in a.parameters:
        _out(
            f"  Parameter      : {p.name} ({p.location}, {p.data_type}, {p.semantic}, "
            f"user_controlled={p.user_controlled})"
        )
    for f in a.sensitive_response_fields:
        _out(f"  Sensitive field: {f.field} [{f.category}] {f.reason}")
    for o in a.observations:
        _out(f"  Observation    : {o}")
    _out("\n[Agent 2: Security Analyst]")
    _out(f"  Overall risk   : {e.overall_risk.upper()} ({e.risk_score}/10)")
    for r in e.risks:
        _out(f"  - {r.category.code} {r.title}  (likelihood={r.likelihood}, impact={r.impact})")
        _out(f"      evidence: {r.evidence}")
    for t in e.recommended_tests:
        _out(f"  Test idea      : {t}")
    for m in e.remediations:
        _out(f"  Remediation    : {m}")
    _out(f"  Analysis review: completeness {e.analysis_review.completeness_score}/5")
    for g in e.analysis_review.gaps:
        _out(f"      gap: {g}")
    run = result.run
    _out("\n[Run]")
    _out(
        f"  run_id={run.get('run_id')} models={run.get('models')} "
        f"duration={run.get('duration_s')}s "
        f"llm_calls={run.get('llm_calls')} tokens={run.get('prompt_tokens')}+"
        f"{run.get('completion_tokens')} guardrail_retries={run.get('guardrail_failures')}"
    )


def cmd_demo(args: argparse.Namespace, settings: Settings) -> int:
    from aisec_worker.crews.endpoint_review.service import (
        load_endpoint,
        review_endpoint,
        run_endpoint_analysis,
    )

    endpoint = load_endpoint(Path(args.endpoint_file) if args.endpoint_file else None)
    if args.analysis_only:
        analysis, run = run_endpoint_analysis(endpoint, settings, preflight=not args.no_preflight)
        payload = {"analysis": analysis.model_dump(mode="json"), "run": run.summary()}
        _out(json.dumps(payload, indent=2))
    else:
        result = review_endpoint(endpoint, settings, preflight=not args.no_preflight)
        payload = result.model_dump(mode="json")
        if args.json:
            _out(json.dumps(payload, indent=2))
        else:
            _print_review(result)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        get_logger("aisec.cli").info("demo.saved", path=str(out))
    return EXIT_OK


# -- main ---------------------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aisec-worker", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    health = sub.add_parser("health", help="check Ollama and the configured model(s)")
    health.add_argument("--deep", action="store_true", help="also run a tiny inference probe")
    health.add_argument("--json", action="store_true", help="machine-readable output")

    prov = sub.add_parser("provision-model", help="create a model with the required context")
    prov.add_argument("--base", required=True, help="installed base model, e.g. qwen2.5:14b")
    prov.add_argument("--name", help="derived model name (default: aisec-<base>-ctx<N>k)")
    prov.add_argument("--num-ctx", type=int, help="context window (default: OLLAMA_NUM_CTX)")

    sub.add_parser("config", help="print effective configuration")

    demo = sub.add_parser("demo", help="run the two-agent endpoint review demonstration")
    demo.add_argument("--endpoint-file", help="JSON endpoint spec (default: bundled sample)")
    demo.add_argument("--output", help="also write the JSON result to this file")
    demo.add_argument("--json", action="store_true", help="print full JSON instead of a summary")
    demo.add_argument("--analysis-only", action="store_true", help="run only the API Analyst")
    demo.add_argument("--no-preflight", action="store_true", help="skip the health check")

    agents = sub.add_parser("agents", help="list the seven agents and their definitions")
    agents.add_argument("--json", action="store_true", help="full definitions as JSON")

    digest = sub.add_parser("digest", help="safely parse an untrusted OpenAPI file (no LLM)")
    digest.add_argument("spec", help="OpenAPI 3.x file (YAML or JSON)")

    one = sub.add_parser("agent", help="run one agent on a JSON input file")
    one.add_argument("key", choices=AGENT_KEYS, help="agent to run")
    one.add_argument(
        "--input", required=True, help="JSON input (agent input schema); recon: OpenAPI file"
    )
    one.add_argument(
        "--simulated-execution", action="store_true", help="executor: in-memory service"
    )
    one.add_argument("--output", help="also write the JSON result to this file")

    from aisec_worker import cli_campaign, cli_eval, cli_security, cli_zap

    cli_campaign.add_parser(sub)
    cli_security.add_parser(sub)
    cli_zap.add_parser(sub)
    cli_eval.add_parser(sub)
    return parser


AGENT_KEYS = [
    "recon",
    "security_analyst",
    "test_designer",
    "payload_validator",
    "executor",
    "result_analyzer",
    "report_generator",
]


def cmd_agents(args: argparse.Namespace) -> int:
    from aisec_worker.agents.registry import describe_all

    described = describe_all()
    if args.json:
        _out(json.dumps(described, indent=2))
        return EXIT_OK
    for i, d in enumerate(described, 1):
        tools = ", ".join(d["security"]["allowed_tools"]) or "none"
        _out(f"{i}. {d['title']}  [{d['key']}]")
        _out(f"   role    : {d['role']}")
        _out(f"   goal    : {d['goal']}")
        _out(f"   llm     : {d['llm']['model']} (temperature {d['llm']['temperature']})")
        _out(f"   tools   : {tools}   network: {d['security']['network']}")
        _out(f"   input   : {d['input_schema']}  ->  output: {d['output_schema']}")
    return EXIT_OK


def cmd_digest(args: argparse.Namespace, settings: Settings) -> int:
    from aisec_worker.openapi import parse_openapi

    digest = parse_openapi(Path(args.spec).read_bytes(), max_bytes=settings.openapi_max_bytes)
    _out(digest.model_dump_json(indent=2))
    return EXIT_OK


def cmd_agent(args: argparse.Namespace, settings: Settings) -> int:
    from aisec_worker.agents import (
        executor,
        payload_validator,
        recon,
        report_generator,
        result_analyzer,
        security_analyst,
        test_designer,
    )
    from aisec_worker.agents.base import AgentRunner
    from aisec_worker.catalogue import load_catalogue

    raw = Path(args.input).read_bytes()

    def catalogue():  # type: ignore[no-untyped-def]
        return load_catalogue(
            settings.safe_catalogue_path, expected_sha256=settings.safe_catalogue_sha256
        )

    with AgentRunner(settings) as runner:
        result: object
        if args.key == "recon":
            from aisec_worker.openapi import parse_openapi

            digest = parse_openapi(raw, max_bytes=settings.openapi_max_bytes)
            result = recon.run_recon(runner, digest, source_name=Path(args.input).name)
        elif args.key == "security_analyst":
            result = runner.run(security_analyst.SECURITY_ANALYST, json.loads(raw)).output
        elif args.key == "test_designer":
            data = runner.validate_input(test_designer.TEST_DESIGNER, json.loads(raw))
            result = test_designer.design_tests(runner, catalogue(), data)
        elif args.key == "payload_validator":
            data = runner.validate_input(payload_validator.PAYLOAD_VALIDATOR, json.loads(raw))
            result = payload_validator.validate_test_plan(runner, catalogue(), data)
        elif args.key == "executor":
            from aisec_worker.execution import GatewayExecutionClient, SimulatedExecutionService

            request = runner.validate_input(executor.EXECUTOR, json.loads(raw))
            service = (
                SimulatedExecutionService(
                    scan_id=request.scan_id, approved=request.approved_tests, budget=request.budget
                )
                if args.simulated_execution
                else GatewayExecutionClient.from_settings(settings)
            )
            outcome = executor.run_executor(runner, service, request)
            result = {
                "summary": outcome.summary,
                "status": outcome.status,
                "tool_calls": outcome.tool_calls,
            }
        elif args.key == "result_analyzer":
            result = result_analyzer.analyze_results(runner, json.loads(raw))
        else:
            result = report_generator.generate_report(runner, json.loads(raw))

    payload = _jsonable(result)
    text = json.dumps(payload, indent=2)
    _out(text)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    return EXIT_OK


def _jsonable(value: object) -> object:
    from pydantic import BaseModel

    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    return value


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    log = get_logger("aisec.cli")
    try:
        if args.command == "provision-model":
            configure_logging()
            return cmd_provision_model(args)
        if args.command == "agents":
            configure_logging()
            return cmd_agents(args)
        settings = load_settings()
        configure_logging(settings.log_level, settings.log_format)
        if args.command == "config":
            return cmd_config(settings)
        if args.command == "health":
            return cmd_health(args, settings)
        if args.command == "digest":
            return cmd_digest(args, settings)
        if args.command == "agent":
            return cmd_agent(args, settings)
        if args.command == "campaign":
            from aisec_worker import cli_campaign

            return cli_campaign.run(args, settings)
        if args.command == "security":
            from aisec_worker import cli_security

            return cli_security.run(args, settings)
        if args.command == "zap":
            from aisec_worker import cli_zap

            return cli_zap.run(args, settings)
        if args.command == "eval":
            from aisec_worker import cli_eval

            return cli_eval.run(args, settings)
        return cmd_demo(args, settings)
    except ConfigurationError as exc:
        configure_logging()
        sys.stderr.write(f"error: {exc.message}\nhint: {exc.hint}\n")
        return EXIT_CONFIG
    except LLMProviderError as exc:
        log.error("cli.llm_unavailable", error_code=exc.code, error=exc.message, hint=exc.hint)
        sys.stderr.write(f"error [{exc.code}]: {exc.message}\nhint: {exc.hint}\n")
        return EXIT_LLM
    except (CrewExecutionError, AgentInputError, PermissionViolationError) as exc:
        log.error("cli.crew_failed", error_code=exc.code, error=exc.message, hint=exc.hint)
        sys.stderr.write(f"error [{exc.code}]: {exc.message}\nhint: {exc.hint}\n")
        return EXIT_CREW
    except (OSError, ValueError) as exc:  # unreadable input file / invalid JSON
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR
    except AISecError as exc:
        sys.stderr.write(f"error [{exc.code}]: {exc}\n")
        return EXIT_ERROR
    except KeyboardInterrupt:
        sys.stderr.write("interrupted\n")
        return 130
    except Exception as exc:  # last resort: log with traceback, never crash silently
        log.exception("cli.unexpected_error", error=str(exc))
        sys.stderr.write(f"unexpected error: {type(exc).__name__}: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
