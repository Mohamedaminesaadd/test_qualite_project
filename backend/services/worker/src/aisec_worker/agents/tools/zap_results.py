"""ZAPResultsTool: normalised OWASP ZAP alerts for this scan (read-only).

Retrieves the alerts ZAP recorded for the scan through a read-only source (the
execution gateway in production), normalises them (``aisec_worker.zap``) and
filters by minimum risk and endpoint. It cannot start, configure or steer a
scan: neither the tool nor any ``ZapResultsSource`` has such an operation.
Alerts for hosts outside the lab target are dropped and counted. Outputs carry
paths and endpoint refs, never hosts, URLs or ZAP attack strings.
"""

from __future__ import annotations

from typing import ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.agents.tools.common import ContextTool, ToolArgs
from aisec_worker.agents.tools.context import ToolFailure
from aisec_worker.errors import ExecutionServiceError
from aisec_worker.zap.normalize import RISK_ORDER, NormalizationResult, ZapAlert, normalize_alerts


class ZapResultsInput(ToolArgs):
    min_risk: Literal["informational", "low", "medium", "high"] = "low"
    endpoint_ref: str | None = Field(default=None, pattern=r"^E\d{2,4}$")
    offset: int = Field(default=0, ge=0, le=2000)
    limit: int = Field(default=10, ge=1, le=50)


class ZapResultsOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alerts: list[ZapAlert]
    total_matching: int
    total_in_scope: int
    dropped_out_of_scope: int
    next_offset: int | None


class ZAPResultsTool(ContextTool):
    name: str = "zap_results"
    description: str = (
        "Read OWASP ZAP alerts recorded for this scan (normalised: risk, confidence, CWE, "
        "endpoint ref, parameter, redacted evidence). Filters: min_risk, endpoint_ref. Read-only: "
        "this tool cannot start or change a scan."
    )
    args_schema: type[BaseModel] = ZapResultsInput
    output_model: ClassVar[type[BaseModel]] = ZapResultsOutput

    def _normalised(self) -> NormalizationResult:
        ctx = self.context
        if ctx.zap_source is None:
            raise ToolFailure(
                "source_unavailable", "no ZAP results source is configured for this run"
            )

        def fetch() -> NormalizationResult:
            try:
                raw = ctx.zap_source.fetch_alerts(ctx.scope.scan_id)  # type: ignore[union-attr]
            except ExecutionServiceError as exc:
                raise ToolFailure(
                    "source_unavailable", f"ZAP results unavailable: {exc.message}"
                ) from exc
            return normalize_alerts(
                raw, allowed_hosts=ctx.scope.target.hosts, inventory=ctx.inventory
            )

        return ctx.memo("zap_alerts", fetch)

    def execute(self, args: ZapResultsInput) -> ZapResultsOutput:
        if args.endpoint_ref:
            self.context.endpoint(args.endpoint_ref)  # validates the ref is in scope
        result = self._normalised()
        threshold = RISK_ORDER[args.min_risk]
        matching = [
            a
            for a in result.alerts
            if RISK_ORDER[a.risk] >= threshold
            and (args.endpoint_ref is None or a.endpoint_ref == args.endpoint_ref)
        ]
        page = matching[args.offset : args.offset + args.limit]
        end = args.offset + len(page)
        return ZapResultsOutput(
            alerts=page,
            total_matching=len(matching),
            total_in_scope=len(result.alerts),
            dropped_out_of_scope=result.dropped_out_of_scope,
            next_offset=end if end < len(matching) else None,
        )
