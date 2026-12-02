"""Agent definitions and the runner that turns them into CrewAI Agents, Tasks and Crews.

An ``AgentDefinition`` is everything that makes an agent what it is:

* persona (role, goal, backstory) from ``config/agents.yaml``;
* prompt and expected output from ``config/tasks.yaml``;
* typed ``input_model`` and ``output_model`` (Pydantic);
* ``render``: input -> prompt variables, split into trusted and untrusted;
* ``check``: deterministic semantic checks of the output against the input,
  run as the task guardrail (failures are fed back and retried);
* its frozen security profile (``permissions.PROFILES[key]``).

``AgentRunner.run`` validates the input, builds the Agent (LLM from
configuration, tools only as the profile allows), builds the Task (strict output
model plus guardrail), verifies permissions, and executes through ``run_crew``
(preflight, execution logging, error mapping, output re-validation).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Any, Generic, TypeVar, cast

import yaml
from crewai import Agent, Crew, Process, Task
from pydantic import BaseModel, ValidationError

from aisec_worker.agents.permissions import (
    READ_ONLY_TOOLS,
    AgentSecurityProfile,
    profile_for,
    verify_agent,
)
from aisec_worker.agents.structured import structured_guardrail
from aisec_worker.agents.tools.base import ScanBoundTool
from aisec_worker.agents.untrusted import prompt_inputs
from aisec_worker.config import Settings
from aisec_worker.crews.runner import CrewRunResult, run_crew
from aisec_worker.errors import AgentInputError, ConfigurationError
from aisec_worker.llm.factory import LLMFactory

InT = TypeVar("InT", bound=BaseModel)
OutT = TypeVar("OutT", bound=BaseModel)

PromptParts = tuple[dict[str, str], dict[str, str]]  # (trusted, untrusted)


@lru_cache(maxsize=1)
def _config(name: str) -> dict[str, dict[str, str]]:
    text = resources.files("aisec_worker.agents").joinpath("config", name).read_text("utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ConfigurationError(f"agents/config/{name} must be a mapping")
    return data


def persona(key: str) -> dict[str, str]:
    try:
        return _config("agents.yaml")[key]
    except KeyError as exc:
        raise ConfigurationError(f"No persona for agent {key!r} in agents.yaml") from exc


def task_template(key: str) -> dict[str, str]:
    try:
        return _config("tasks.yaml")[key]
    except KeyError as exc:
        raise ConfigurationError(f"No task for agent {key!r} in tasks.yaml") from exc


@dataclass(frozen=True)
class AgentDefinition(Generic[InT, OutT]):
    key: str
    title: str
    input_model: type[InT]
    output_model: type[OutT]
    temperature: float
    render: Callable[[InT], PromptParts]
    check: Callable[[InT, OutT, Mapping[str, Any]], list[str]]
    error_handling: tuple[str, ...] = ()

    @property
    def profile(self) -> AgentSecurityProfile:
        return profile_for(self.key)

    @property
    def persona(self) -> dict[str, str]:
        return persona(self.key)

    @property
    def task(self) -> dict[str, str]:
        return task_template(self.key)

    def describe(self) -> dict[str, Any]:
        p = self.persona
        return {
            "key": self.key,
            "title": self.title,
            "role": p["role"],
            "goal": p["goal"],
            "backstory": p["backstory"],
            "llm": {
                "model": f"OLLAMA_AGENT_MODELS[{self.key!r}] or OLLAMA_MODEL",
                "temperature": self.temperature,
            },
            "security": self.profile.describe(),
            "expected_output": self.task["expected_output"],
            "input_schema": self.input_model.__name__,
            "output_schema": self.output_model.__name__,
            "error_handling": list(self.error_handling),
        }


def toolkit_for(key: str, tool_context: Any) -> list[ScanBoundTool]:
    """The agent's read-only tools bound to ``tool_context`` (none if it is None)."""
    if tool_context is None:
        return []
    from aisec_worker.agents.tools.toolkit import build_toolkit  # avoids an import cycle

    return list(build_toolkit(key, tool_context))


@dataclass(frozen=True)
class AgentRun(Generic[OutT]):
    output: OutT
    run: CrewRunResult
    extras: Mapping[str, Any] = field(default_factory=dict)


class AgentRunner:
    """Builds and runs single-agent crews from ``AgentDefinition``s."""

    def __init__(self, settings: Settings, llm_factory: LLMFactory | None = None) -> None:
        self.settings = settings
        self._owns_factory = llm_factory is None
        self.llm_factory = llm_factory or LLMFactory.from_settings(settings)

    def close(self) -> None:
        if self._owns_factory:
            self.llm_factory.provider.close()

    def __enter__(self) -> AgentRunner:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- construction ------------------------------------------------------------------------

    def build_agent(
        self, definition: AgentDefinition[Any, Any], tools: Sequence[ScanBoundTool] = ()
    ) -> Agent:
        profile = definition.profile
        p = definition.persona
        max_iter = (
            profile.max_iter if tools else min(self.settings.agent_max_iter, profile.max_iter)
        )
        agent = Agent(
            role=p["role"],
            goal=p["goal"],
            backstory=p["backstory"],
            llm=self.llm_factory.for_agent(definition.key, temperature=definition.temperature),
            tools=list(tools),
            allow_delegation=False,
            allow_code_execution=False,
            max_iter=max_iter,
            max_rpm=profile.max_rpm,
            cache=False,
            verbose=False,
        )
        verify_agent(agent, profile)
        return agent

    def build_task(
        self,
        definition: AgentDefinition[InT, OutT],
        agent: Agent,
        data: InT,
        extras: Mapping[str, Any],
    ) -> Task:
        template = definition.task

        def check(output: OutT) -> list[str]:
            return definition.check(data, output, extras)

        description = template["description"]
        read_only = [t.name for t in agent.tools or [] if t.name in READ_ONLY_TOOLS]
        if read_only:
            # CrewAI lists the tools' schemas itself; this tells the model what they are for.
            # (No braces here: the text is interpolated as part of the template.)
            description += (
                "\n\nYou have read-only tools bound to this authorized lab scan: "
                + ", ".join(read_only)
                + ". Use them to look up facts you need, referring to items by the refs shown "
                "above. They never contact the target. Then give the final answer as the "
                "required JSON object."
            )

        return Task(
            name=definition.key,
            description=description,
            expected_output=template["expected_output"],
            agent=agent,
            output_pydantic=definition.output_model,
            guardrail=structured_guardrail(
                definition.output_model, check, f"{definition.key}_guardrail"
            ),
            guardrail_max_retries=self.settings.guardrail_max_retries,
        )

    # -- execution ---------------------------------------------------------------------------

    def validate_input(
        self, definition: AgentDefinition[InT, OutT], data: InT | Mapping[str, Any]
    ) -> InT:
        if isinstance(data, definition.input_model):
            return data
        try:
            return definition.input_model.model_validate(data)
        except ValidationError as exc:
            raise AgentInputError(
                f"Invalid input for the {definition.title}: {exc.error_count()} problem(s): "
                + "; ".join(
                    f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:5]
                )
            ) from exc

    def run(
        self,
        definition: AgentDefinition[InT, OutT],
        data: InT | Mapping[str, Any],
        *,
        tools: Sequence[ScanBoundTool] = (),
        extras: Mapping[str, Any] | None = None,
        preflight: bool = True,
    ) -> AgentRun[OutT]:
        value = self.validate_input(definition, data)
        extras = dict(extras or {})
        trusted, untrusted = definition.render(value)
        template = definition.task
        inputs = prompt_inputs(
            [template["description"], template["expected_output"]],
            trusted=trusted,
            untrusted=untrusted,
        )

        agent = self.build_agent(definition, tools)
        task = self.build_task(definition, agent, value, extras)
        crew = Crew(
            name=f"agent:{definition.key}",
            agents=[agent],
            tasks=[task],
            process=Process.sequential,
            memory=False,
            cache=False,
            verbose=False,
        )
        result = run_crew(
            crew,
            inputs=inputs,
            expected_outputs={definition.key: definition.output_model},
            llm_factory=self.llm_factory,
            agent_keys=[definition.key],
            preflight=preflight,
            permissions=[(agent, definition.profile)],
        )
        return AgentRun(
            output=cast(OutT, result.outputs[definition.key]), run=result, extras=extras
        )
