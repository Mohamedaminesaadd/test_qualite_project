"""EndpointAnalysisTool: deterministic characteristics of one in-scope endpoint.

Given an endpoint ref from this scan's inventory, it returns whether the
endpoint changes state, which inputs select objects, carry URLs or files or set
privileges, which operations are sensitive (authentication, administration,
payment, ...), which response fields are sensitive, and which OWASP API Top 10
(2023) categories are worth examining, each with its reasons. The rules live
in ``aisec_worker.analysis.endpoint``; this tool only adapts them to CrewAI.
"""

from __future__ import annotations

from typing import ClassVar

from pydantic import BaseModel, Field

from aisec_worker.agents.tools.common import ContextTool, ToolArgs
from aisec_worker.analysis.endpoint import EndpointCharacteristics, characterize


class EndpointAnalysisInput(ToolArgs):
    endpoint_ref: str = Field(pattern=r"^E\d{2,4}$", description="Endpoint ref from the inventory.")


class EndpointAnalysisTool(ContextTool):
    name: str = "endpoint_analysis"
    description: str = (
        "Analyse one endpoint of this scan by its ref (e.g. E02): state-changing or not, object "
        "identifiers, URL-like/file/privilege inputs, sensitive operations, sensitive response "
        "fields and suggested OWASP API Top 10 (2023) categories with reasons."
    )
    args_schema: type[BaseModel] = EndpointAnalysisInput
    output_model: ClassVar[type[BaseModel]] = EndpointCharacteristics

    def execute(self, args: EndpointAnalysisInput) -> EndpointCharacteristics:
        return characterize(self.context.endpoint(args.endpoint_ref))
