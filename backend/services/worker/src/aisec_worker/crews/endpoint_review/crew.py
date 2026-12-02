"""Endpoint-review demo crew: API Analyst -> Security Analyst (sequential, no delegation).

The data flow is explicit: ``evaluate_endpoint`` receives ``analyze_endpoint``'s
validated output through ``context``; the agents never converse.
"""

from __future__ import annotations

import re
from typing import Any

from crewai import Agent, Crew, Process, Task
from crewai.agents.agent_builder.base_agent import BaseAgent
from crewai.project import CrewBase, agent, crew, task

from aisec_worker.contracts.common import OwaspApiCategory, severity_bands_prompt
from aisec_worker.contracts.endpoint_review import (
    EndpointAnalysis,
    EndpointSpec,
    SecurityEvaluation,
)
from aisec_worker.crews.endpoint_review.guardrails import (
    endpoint_analysis_guardrail,
    security_evaluation_guardrail,
)
from aisec_worker.llm.factory import LLMFactory

AGENT_KEYS = ["api_analyst", "security_analyst"]
TASK_OUTPUTS: dict[str, type] = {
    "analyze_endpoint": EndpointAnalysis,
    "evaluate_endpoint": SecurityEvaluation,
}


@CrewBase
class EndpointReviewCrew:
    agents_config = "config/agents.yaml"
    tasks_config = "config/tasks.yaml"

    agents: list[BaseAgent]
    tasks: list[Task]

    def __init__(
        self,
        llm_factory: LLMFactory,
        endpoint: EndpointSpec,
        *,
        guardrail_max_retries: int = 2,
        agent_max_iter: int = 3,
    ) -> None:
        self.llm_factory = llm_factory
        self.endpoint = endpoint
        self.guardrail_max_retries = guardrail_max_retries
        self.agent_max_iter = agent_max_iter

    # -- agents (no tools, no delegation, no code execution) ---------------------------------

    def _agent(self, key: str) -> Agent:
        return Agent(
            config=self.agents_config[key],  # type: ignore[index]
            llm=self.llm_factory.for_agent(key),
            tools=[],
            allow_delegation=False,
            allow_code_execution=False,
            max_iter=self.agent_max_iter,
            cache=False,
            verbose=False,
        )

    @agent
    def api_analyst(self) -> Agent:
        return self._agent("api_analyst")

    @agent
    def security_analyst(self) -> Agent:
        return self._agent("security_analyst")

    # -- tasks -------------------------------------------------------------------------------

    @task
    def analyze_endpoint(self) -> Task:
        return Task(
            config=self.tasks_config["analyze_endpoint"],  # type: ignore[index]
            output_pydantic=EndpointAnalysis,
            guardrail=endpoint_analysis_guardrail(self.endpoint),
            guardrail_max_retries=self.guardrail_max_retries,
        )

    @task
    def evaluate_endpoint(self) -> Task:
        return Task(
            config=self.tasks_config["evaluate_endpoint"],  # type: ignore[index]
            context=[self.analyze_endpoint()],
            output_pydantic=SecurityEvaluation,
            guardrail=security_evaluation_guardrail(self.endpoint),
            guardrail_max_retries=self.guardrail_max_retries,
        )

    # -- crews -------------------------------------------------------------------------------

    @crew
    def crew(self) -> Crew:
        return Crew(
            name="endpoint_review",
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            memory=False,
            cache=False,
            verbose=False,
        )

    def analysis_only_crew(self) -> Crew:
        """Single-agent crew (API Analyst only): a cheap smoke test of the LLM stack."""
        return Crew(
            name="endpoint_analysis",
            agents=[self.api_analyst()],
            tasks=[self.analyze_endpoint()],
            process=Process.sequential,
            memory=False,
            cache=False,
            verbose=False,
        )

    # -- inputs ------------------------------------------------------------------------------

    def inputs(self) -> dict[str, Any]:
        """Kickoff inputs. Untrusted values are neutralised against template injection.

        CrewAI interpolates with sequential ``str.replace`` per placeholder, so a
        literal ``{method}`` inside target data would itself be expanded. Our own
        placeholder names are therefore defused inside untrusted values.
        """
        trusted = {
            "owasp_categories": OwaspApiCategory.prompt_list(),
            "severity_bands": severity_bands_prompt(),
        }
        untrusted = {
            "endpoint_json": self.endpoint.to_prompt_json(),
            "method": self.endpoint.method,
            "path": self.endpoint.path,
        }
        names = [*trusted, *untrusted]
        pattern = re.compile(r"\{(" + "|".join(map(re.escape, names)) + r")\}")
        defused = {k: pattern.sub(r"(\1)", v) for k, v in untrusted.items()}
        return {**trusted, **defused}
