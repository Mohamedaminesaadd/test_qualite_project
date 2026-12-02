# ruff: noqa: E501  (dense test-double literals, kept unformatted on purpose)
"""A prompt-driven stand-in for the LLM that answers as each of the seven agents.

It reads the fenced JSON the platform puts in every prompt (the same data a
real model sees) and produces answers that satisfy each agent's schema and
guardrail. That lets the complete workflow (Flows, crews, guardrails,
permission checks, approval gate, tools) run deterministically in tests.

Failure injection: ``garbage[role] = n`` makes that agent answer with non-JSON
``n`` times (to exercise retries and retry limits). ``reject_refs`` makes the
Payload Validator reject those tests.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from aisec_worker.analysis.endpoint import characterize
from aisec_worker.catalogue import SafeTestingCatalogue, load_catalogue
from aisec_worker.contracts.common import OwaspApiCategory
from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.contracts.test_plan import TestCaseSpec
from support.fake_llm import tool_call

_BLOCK = re.compile(r'<untrusted_data source="([a-z_]+)">\s*(.*?)\s*</untrusted_data>', re.DOTALL)
_SENSITIVITY = {"password": "credential", "passwordhash": "credential", "email": "personal_data",
                "role": "authorization", "token": "security_token", "umail": "personal_data"}  # fmt: skip
CONFIRMED_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"  # 7.1 high


def _blocks(prompt: str) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for name, body in _BLOCK.findall(prompt):
        try:
            found[name] = json.loads(body)
        except ValueError:
            found[name] = body
    return found


def _role(prompt: str) -> str:
    m = re.search(r"You are ([A-Za-z ]+?)\.", prompt)
    return m.group(1).strip() if m else ""


@dataclass
class MockCrewBrain:
    catalogue: SafeTestingCatalogue = field(default_factory=load_catalogue)
    garbage: dict[str, int] = field(default_factory=dict)
    reject_refs: set[str] = field(default_factory=set)
    seen: Counter[str] = field(default_factory=Counter)

    def __call__(self, prompt: str, tools: list[str]) -> Any:
        role = _role(prompt)
        self.seen[role] += 1
        if self.garbage.get(role, 0) > 0:
            self.garbage[role] -= 1
            return "I am unable to produce JSON right now."
        handler = {
            "API Architecture Analyst": self.recon,
            "API Security Specialist": self.analyst,
            "Security Test Designer": self.designer,
            "Security Policy Reviewer": self.validator,
            "Authorized Test Operator": self.executor,
            "Security Findings Analyst": self.analyzer,
            "Security Reporting Specialist": self.reporter,
        }.get(role)
        if handler is None:
            raise AssertionError(f"mock brain: unknown agent role {role!r}")
        return handler(prompt)

    # 1 ---------------------------------------------------------------------------------------
    def recon(self, prompt: str) -> str:
        digest = _blocks(prompt)["api_description_digest"]
        endpoints = []
        for op in digest["operations"]:

            def field_(f: dict[str, Any]) -> dict[str, Any]:
                leaf = f["name"].rsplit(".", 1)[-1].removesuffix("[]").lower()
                return {
                    "name": f["name"],
                    "data_type": f["schema_type"],
                    "sensitivity": _SENSITIVITY.get(leaf, "none"),
                }

            endpoints.append({
                "ref": op["ref"], "method": op["method"], "path": op["path"],
                "summary": op.get("summary") or f"{op['method']} {op['path']}",
                "auth_required": bool(op.get("security")), "auth_schemes": op.get("security", []),
                "parameters": [{
                    "name": p["name"], "location": p["location"], "data_type": p["schema_type"],
                    "required": p["required"],
                    "semantic": "object_identifier" if p["name"].lower().endswith("id") else
                                ("pagination" if p["name"] in ("limit", "page") else "search_query"),
                    "user_controlled": p["location"] in ("path", "query", "body"),
                } for p in op.get("parameters", [])],
                "request_fields": [field_(f) for f in op.get("request_fields", [])],
                "response_fields": [field_(f) for f in op.get("response_fields", [])],
            })  # fmt: skip
        return json.dumps(
            {"endpoints": endpoints, "observations": ["Bearer JWT on most operations."]}
        )

    # 2 ---------------------------------------------------------------------------------------
    def analyst(self, prompt: str) -> str:
        risks = []
        for raw in _blocks(prompt)["api_inventory"]:
            chars = characterize(InventoryEndpoint.model_validate(raw))
            for hint in chars.candidate_categories:
                if hint.strength == "low":
                    continue
                high = hint.strength == "high"
                risks.append({
                    "endpoint_ref": raw["ref"], "category": hint.category.value,
                    "title": f"{hint.category.code} on {raw['path']}"[:150],
                    "likelihood": "high" if high else "medium", "impact": "high" if high else "medium",
                    "priority": "P1" if high else "P2",
                    "rationale": "; ".join(hint.reasons)[:500], "evidence": hint.reasons[0][:500],
                })  # fmt: skip
        return json.dumps(
            {"risks": risks, "summary": "Authenticated member API with public search."}
        )

    # 3 ---------------------------------------------------------------------------------------
    def designer(self, prompt: str) -> str:
        blocks = _blocks(prompt)
        endpoints = {e["ref"]: InventoryEndpoint.model_validate(e) for e in blocks["endpoints"]}
        limit = int(re.search(r"At most (\d+) tests per endpoint", prompt).group(1))  # type: ignore[union-attr]
        profiles = re.search(r"Auth profiles available \(names only\): ([^\n]+)", prompt).group(1)  # type: ignore[union-attr]
        profiles_list = [p.strip() for p in profiles.split(",")]
        tests: list[dict[str, Any]] = []
        per_endpoint: Counter[str] = Counter()
        for risk in blocks["risks"]:
            ep = endpoints.get(risk["endpoint_ref"])
            if ep is None or per_endpoint[ep.ref] >= limit:
                continue
            category = OwaspApiCategory(risk["category"])
            for technique in self.catalogue.views():
                if technique.category is not category or ep.method not in technique.methods:
                    continue
                candidate = self._recipe(ep, technique.id, category, len(tests) + 1, profiles_list)
                if candidate is None:
                    continue
                spec = TestCaseSpec.model_validate(candidate)
                if self.catalogue.check(spec, ep, profiles_list).allowed:
                    tests.append(candidate)
                    per_endpoint[ep.ref] += 1
                    break
        return json.dumps({"test_cases": tests})

    def _recipe(self, ep: InventoryEndpoint, tid: str, cat: OwaspApiCategory, n: int,
                profiles: list[str]) -> dict[str, Any] | None:  # fmt: skip
        technique = self.catalogue.technique(tid)
        assert technique is not None
        path_params = [p.name for p in ep.parameters if p.location == "path"]
        query_params = [p.name for p in ep.parameters if p.location == "query"]
        mutations: list[dict[str, Any]] = []
        profile = "user_a" if ep.auth_required else "anonymous"
        if technique.required_auth_profile:
            profile = technique.required_auth_profile
        if tid == "api1.cross_user_object_access":
            if not path_params:
                return None
            mutations = [
                {
                    "location": "path",
                    "name": path_params[0],
                    "value": "{{OBJECT_ID_OF:user_b}}",
                    "payload_ref": None,
                }
            ]
        elif tid == "api3.mass_assignment_privileged_field":
            mutations = [
                {"location": "body", "name": "role", "value": None, "payload_ref": "role_admin"}
            ]
        elif tid in ("api8.sqli_error_based", "api8.sqli_boolean_based"):
            target = query_params[:1] or [f.name for f in ep.request_fields][:1]
            if not target:
                return None
            location = "query" if query_params else "body"
            payload = "single_quote" if tid.endswith("error_based") else "login_comment"
            mutations = [
                {"location": location, "name": target[0], "value": None, "payload_ref": payload}
            ]
        elif technique.payloads or technique.requires_placeholder:
            return None  # keep the mock brain to simple, always-valid recipes
        if profile not in profiles:
            return None
        return {
            "ref": f"TC{n:02d}", "endpoint_ref": ep.ref, "category": cat.value, "technique_id": tid,
            "auth_profile": profile, "mutations": mutations,
            "expected_secure_behavior": "The API refuses the request or returns only permitted data.",
            "detectors": list(technique.detectors[:2]), "priority": "P1" if cat.code in ("API1:2023", "API3:2023") else "P2",
            "rationale": f"Checks {cat.code} on {ep.method} {ep.path}.",
        }  # fmt: skip

    # 4 ---------------------------------------------------------------------------------------
    def validator(self, prompt: str) -> str:
        verdicts = []
        for test in _blocks(prompt)["proposed_tests"]:
            ref = test["ref"]
            if ref in self.reject_refs:
                verdicts.append(
                    {
                        "test_ref": ref,
                        "verdict": "reject",
                        "reasons": ["may_corrupt_shared_state"],
                        "note": "Would alter shared lab data.",
                    }
                )
            else:
                verdicts.append(
                    {
                        "test_ref": ref,
                        "verdict": "approve",
                        "reasons": ["approved_safe"],
                        "note": "Relevant, read-mostly and observable.",
                    }
                )
        return json.dumps({"verdicts": verdicts})

    # 5 ---------------------------------------------------------------------------------------
    def executor(self, prompt: str) -> Any:
        results = prompt.count('"budget_remaining"')
        plan = [("get_execution_status", {}), ("execute_next_batch", {"priority": "P1"}),
                ("execute_next_batch", {"priority": "P2"}), ("execute_next_batch", {"priority": "P3"}),
                ("get_execution_status", {})]  # fmt: skip
        if results < len(plan):
            name, args = plan[results]
            return [tool_call(name, **args)]
        status = re.findall(
            r'"state":"(\w+)","executed":(\d+),"failed":(\d+),"remaining":(\{[^}]*\})', prompt
        )[-1]
        remaining = json.loads(status[3])
        return json.dumps({
            "batches_requested": 3, "tests_executed": int(status[1]), "tests_failed": int(status[2]),
            "priorities_completed": [p for p, n in remaining.items() if n == 0],
            "stop_reason": "completed", "notes": ["Executed P1, P2 then P3."],
        })  # fmt: skip

    # 6 ---------------------------------------------------------------------------------------
    def analyzer(self, prompt: str) -> str:
        blocks = _blocks(prompt)
        endpoint, tests, evidence = (
            blocks["endpoint"],
            blocks["tests"],
            blocks["execution_evidence"],
        )
        rank = {"weak": 1, "medium": 2, "strong": 3}
        baseline_refs = [e["ref"] for e in evidence if e["kind"] == "baseline"]
        findings = []
        for test in tests:
            items = [e for e in evidence if e.get("test_ref") == test["ref"]]
            strength = max(
                (rank[s["strength"]] for e in items for s in e.get("signals", [])), default=0
            )
            secure = any(e.get("status_code") in (401, 403) for e in items)
            if strength >= 2:
                classification, severity, vector = "confirmed", "high", CONFIRMED_VECTOR
            elif strength == 1:
                classification, severity, vector = "potential", "medium", None
            else:
                classification, severity, vector = (
                    ("false_positive" if secure else "inconclusive"),
                    "low",
                    None,
                )
            findings.append({
                "ref": f"F{len(findings) + 1:02d}", "endpoint_ref": endpoint["ref"], "test_refs": [test["ref"]],
                "category": test["category"], "title": f"{test['technique_id']} on {endpoint['path']}"[:150],
                "classification": classification, "severity": severity, "cvss_vector": vector,
                "evidence_refs": [e["ref"] for e in items] + baseline_refs[:1] or baseline_refs[:1],
                "reasoning": f"Strongest detector signal: {strength}. Status codes: "
                             f"{[e.get('status_code') for e in items]}.",
                "remediation": "Enforce authorization and input handling on this endpoint.",
            })  # fmt: skip
        return json.dumps({"findings": findings})

    # 7 ---------------------------------------------------------------------------------------
    def reporter(self, prompt: str) -> str:
        findings = _blocks(prompt)["verified_findings"]
        refs = [f["ref"] for f in findings]
        return json.dumps({
            "executive_summary": "The assessment found weaknesses in object-level authorization and input "
                                 "handling. Fix authorization checks first, then input validation.",
            "scope_and_methodology": "Simulated isolated lab; OWASP API Security Top 10 (2023); AI-assisted "
                                     "design with deterministic validation and execution.",
            "finding_narratives": [{
                "finding_ref": f["ref"], "narrative": f"{f['title']}: {f['reasoning']}"[:1400],
                "business_impact": "Unauthorized access to member data or service internals.",
                "remediation_steps": [f["remediation"][:500]],
            } for f in findings],
            "remediation_roadmap": ([{"horizon": "immediate", "action": "Fix the reported weaknesses.",
                                      "finding_refs": refs}] if refs else []),
            "conclusion": "Address the authorization weaknesses before exposing the API.",
        })  # fmt: skip
