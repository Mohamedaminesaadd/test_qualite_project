"""Scans: the CrewAI workflow over REST, end to end, with status and agent tracking.

The real FastAPI app, real PostgreSQL, real CrewAI Flows and crews in the embedded scan
worker; only the model is scripted (mock brain) and execution is the mock lab's simulation.
"""

from __future__ import annotations

import time
from typing import Any

from conftest import Lab, import_mock_spec, start_scan
from sqlalchemy import select, text
from support.mock_brain import MockCrewBrain

from aisec_api.db.models import (
    AgentExecution,
    Evidence,
    ScanJob,
    ScanStatus,
    SecurityTestResult,
    TestScenario,
    ZapAlert,
    ZapScanRun,
)
from aisec_worker.contracts.common import OwaspApiCategory

DONE = (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED)


def _approve(
    lab: Lab, scan: dict[str, Any], who: str = "bob", decision: str = "approved", **kw: Any
):  # type: ignore[no-untyped-def]
    body = {"decision": decision, "plan_sha256": scan["approval_request"]["plan_sha256"], **kw}
    return lab.client.post(
        f"/api/v1/scans/{scan['scan_id']}/approval", headers=lab.h(who), json=body
    )


def _run_to_approval(lab: Lab, **options: int) -> dict[str, Any]:
    created = start_scan(lab, **options)
    return lab.wait(created["scan_id"], ScanStatus.WAITING_FOR_APPROVAL, *DONE)


# -- POST /scans, GET /scans/{id}: queued, then planned by the worker ---------------------------


def test_creating_a_scan_is_accepted_and_planned_in_the_background(lab: Lab) -> None:
    created = start_scan(lab)
    assert created["status"] == ScanStatus.PENDING.value
    assert created["target_id"] == "mock-library" and created["created_by"] == "alice"
    assert created["execution_mode"] == "simulated"
    planned = lab.wait(created["scan_id"], ScanStatus.WAITING_FOR_APPROVAL, *DONE)
    assert planned["status"] == "WAITING_FOR_APPROVAL", planned["error_message"]
    assert planned["phase"] == "awaiting_approval"
    request = planned["approval_request"]
    assert len(request["plan_sha256"]) == 64 and request["test_refs"]
    stages = [s["stage"] for s in planned["stages"]]
    assert stages[:6] == [
        "preflight",
        "reconnaissance",
        "risk_analysis",
        "test_design",
        "payload_validation",
        "policy_gate",
    ]
    assert planned["counts"]["agent_executions"] >= 4 and planned["counts"]["test_scenarios"] >= 1
    assert planned["counts"]["vulnerabilities"] == 0  # nothing executed before approval


def test_scan_creation_returns_immediately_while_the_worker_is_busy(lab: Lab) -> None:
    lab.delay_s[0] = 0.4  # every scripted LLM call now takes 0.4 s
    first = start_scan(lab)
    lab.wait(first["scan_id"], ScanStatus.RUNNING, ScanStatus.WAITING_FOR_APPROVAL)
    began = time.monotonic()
    spec_id = first["specification_id"]
    response = lab.client.post(
        "/api/v1/scans",
        headers=lab.h("alice"),
        json={"target_id": "mock-library", "specification_id": spec_id},
    )
    assert response.status_code == 202
    assert lab.client.get("/health").status_code == 200
    assert time.monotonic() - began < 2.0  # not waiting for CrewAI
    lab.delay_s[0] = 0.0
    for scan_id in (first["scan_id"], response.json()["scan_id"]):
        lab.wait(scan_id, ScanStatus.WAITING_FOR_APPROVAL, *DONE, timeout=120)


def test_scan_requests_are_validated(lab: Lab) -> None:
    spec = import_mock_spec(lab)

    def post(body: dict):  # type: ignore[no-untyped-def,type-arg]
        return lab.client.post("/api/v1/scans", headers=lab.h("alice"), json=body)

    assert post({"target_id": "prod-shop", "specification_id": spec["id"]}).status_code == 404
    mismatch = post({"target_id": "juice-shop", "specification_id": spec["id"]})
    assert mismatch.status_code == 422 and mismatch.json()["error"] == "spec_mismatch"
    bad_options = {
        "target_id": "mock-library",
        "specification_id": spec["id"],
        "options": {"campaign_max_endpoints": 99},
    }
    assert post(bad_options).status_code == 422
    assert (
        post(
            {"target_id": "mock-library", "specification_id": spec["id"], "url": "http://x"}
        ).status_code
        == 422
    )


def test_scans_need_an_active_target_authorization(lab: Lab) -> None:
    spec = import_mock_spec(lab)
    with lab.db.sync_session() as s:
        s.execute(
            text(
                "UPDATE targets SET authorized_until = now() - interval '1 minute' "
                "WHERE target_id = 'mock-library'"
            )
        )
        s.commit()
    response = lab.client.post(
        "/api/v1/scans",
        headers=lab.h("alice"),
        json={"target_id": "mock-library", "specification_id": spec["id"]},
    )
    assert response.status_code == 403 and response.json()["error"] == "target_not_authorized"


# -- GET /scans ---------------------------------------------------------------------------------


def test_listing_filters_and_paginates(lab: Lab) -> None:
    a = _run_to_approval(lab)
    b = start_scan(lab)
    lab.client.post(f"/api/v1/scans/{b['scan_id']}/cancel", headers=lab.h("alice"))
    lab.wait(b["scan_id"], *DONE)
    viewer = lab.h("viewer")
    everything = lab.client.get("/api/v1/scans", headers=viewer).json()
    assert everything["total"] == 2 and {s["scan_id"] for s in everything["items"]} == {
        a["scan_id"],
        b["scan_id"],
    }
    waiting = lab.client.get("/api/v1/scans?status=WAITING_FOR_APPROVAL", headers=viewer).json()
    assert [s["scan_id"] for s in waiting["items"]] == [a["scan_id"]]
    page = lab.client.get("/api/v1/scans?limit=1&offset=1", headers=viewer).json()
    assert page["total"] == 2 and len(page["items"]) == 1
    assert lab.client.get("/api/v1/scans?target_id=juice-shop", headers=viewer).json()["total"] == 0
    assert lab.client.get("/api/v1/scans?status=BOGUS", headers=viewer).status_code == 422


# -- approval -> execution -> findings, agents, report ------------------------------------------


def test_full_workflow_approval_execution_findings_and_report(lab: Lab) -> None:
    scan = _run_to_approval(lab)
    scan_id = scan["scan_id"]
    assert lab.client.get(f"/api/v1/reports/{scan_id}", headers=lab.h("viewer")).status_code == 404
    wrong = _approve(lab, scan, plan_sha256="0" * 64)
    assert wrong.status_code == 422 and wrong.json()["error"] == "approval_invalid"

    approved = _approve(lab, scan, comment="lab only")
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] in ("PENDING", "RUNNING", "COMPLETED")
    done = lab.wait(scan_id, *DONE)
    assert done["status"] == "COMPLETED", done["error_message"]
    assert (
        done["approval_decision"]["approver"] == "bob"
        and done["approval_decision"]["decision"] == "approved"
    )
    assert [s["stage"] for s in done["stages"]][-4:] == [
        "execution_authorization",
        "test_execution",
        "result_analysis",
        "report_generation",
    ]

    findings = lab.client.get(f"/api/v1/scans/{scan_id}/findings", headers=lab.h("viewer")).json()
    assert findings["findings"] and findings["test_results"] >= 1
    bola = [f for f in findings["findings"] if f["category"] == OwaspApiCategory.API1.code]
    assert bola and bola[0]["evidence"] and bola[0]["path"] == "/api/members/{memberId}"
    assert all(f["evidence"] or not f["evidence_refs"] for f in findings["findings"])

    report = lab.client.get(f"/api/v1/reports/{scan_id}", headers=lab.h("viewer")).json()
    assert report["markdown"].startswith("# Security assessment")
    assert report["metrics"]["total_findings"] == len(findings["findings"])
    assert report["comparison"]["summary"]["note"] == "no ZAP alerts recorded for this target"
    markdown = lab.client.get(f"/api/v1/reports/{scan_id}?format=markdown", headers=lab.h("viewer"))
    assert (
        markdown.headers["content-type"].startswith("text/markdown")
        and markdown.text == report["markdown"]
    )

    with lab.db.sync_session() as s:  # every artefact persisted in its own table
        assert s.scalar(select(SecurityTestResult.simulated)) is True
        assert len(s.scalars(select(Evidence)).all()) >= 2
        assert all(t.validation_status != "pending" for t in s.scalars(select(TestScenario)))
        assert s.scalars(select(ScanJob.status)).all() == ["done", "done"]
    actions = [
        e["action"]
        for e in lab.client.get(
            f"/api/v1/audit-logs?resource_id={scan_id}", headers=lab.h("admin")
        ).json()
    ]
    assert {
        "scan.created",
        "scan.plan.started",
        "scan.approved",
        "scan.execute.started",
        "scan.completed",
    } <= set(actions)


def test_agent_executions_are_tracked_with_outputs(lab: Lab) -> None:
    scan = _run_to_approval(lab)
    agents = lab.client.get(
        f"/api/v1/scans/{scan['scan_id']}/agents", headers=lab.h("viewer")
    ).json()
    keys = [a["agent_key"] for a in agents]
    assert keys[:4] == ["recon", "security_analyst", "test_designer", "payload_validator"]
    first = agents[0]
    assert first["status"] == "succeeded" and first["stage"] == "reconnaissance" and first["unit"]
    assert len(first["input_sha256"]) == 64 and first["input_bytes"] > 0
    assert first["duration_s"] is not None and first["output"] is None  # outputs only on request
    detailed = lab.client.get(
        f"/api/v1/scans/{scan['scan_id']}/agents?include_output=true", headers=lab.h("viewer")
    ).json()
    assert "endpoints" in detailed[0]["output"]
    _approve(lab, scan)
    lab.wait(scan["scan_id"], *DONE)
    keys = {
        a["agent_key"]
        for a in lab.client.get(
            f"/api/v1/scans/{scan['scan_id']}/agents", headers=lab.h("viewer")
        ).json()
    }
    assert {"executor", "result_analyzer", "report_generator"} <= keys


def test_rejection_cancels_the_scan_and_nothing_executes(lab: Lab) -> None:
    scan = _run_to_approval(lab)
    rejected = _approve(lab, scan, decision="rejected", comment="out of scope today")
    assert rejected.status_code == 200 and rejected.json()["status"] == "CANCELLED"
    assert rejected.json()["phase"] == "rejected"
    time.sleep(0.3)
    with lab.db.sync_session() as s:
        assert s.scalars(select(ScanJob.kind)).all() == ["plan"]  # no execute job
    assert _approve(lab, scan).status_code == 409


def test_the_creator_cannot_approve_their_own_scan(lab: Lab) -> None:
    created = start_scan(lab, who="bob")  # an approver may start scans ...
    scan = lab.wait(created["scan_id"], ScanStatus.WAITING_FOR_APPROVAL, *DONE)
    response = _approve(lab, scan, who="bob")  # ... but not approve them
    assert response.status_code == 403 and response.json()["error"] == "self_approval"
    assert _approve(lab, scan, who="admin").status_code == 200


def test_approval_only_while_waiting_and_only_by_approvers(lab: Lab) -> None:
    scan = _run_to_approval(lab)
    assert _approve(lab, scan, who="alice").status_code == 403  # analyst
    assert _approve(lab, scan, who="viewer").status_code == 403
    lab.client.post(
        "/api/v1/scans/x/approval",
        headers=lab.h("bob"),
        json={"decision": "approved", "plan_sha256": "0" * 64},
    )
    pending = start_scan(lab)
    early = lab.client.post(
        f"/api/v1/scans/{pending['scan_id']}/approval",
        headers=lab.h("bob"),
        json={"decision": "approved", "plan_sha256": "0" * 64},
    )
    assert early.status_code == 409 and early.json()["error"] == "not_awaiting_approval"


# -- cancellation and failures --------------------------------------------------------------------


def test_cancelling_a_pending_scan(lab: Lab) -> None:
    lab.delay_s[0] = 0.5
    busy = start_scan(lab)  # keeps the single worker busy
    queued = start_scan(lab)
    response = lab.client.post(f"/api/v1/scans/{queued['scan_id']}/cancel", headers=lab.h("alice"))
    assert response.status_code == 202 and response.json()["status"] == "CANCELLED"
    assert response.json()["phase"] == "cancelled"
    lab.delay_s[0] = 0.0
    lab.wait(busy["scan_id"], ScanStatus.WAITING_FOR_APPROVAL, *DONE, timeout=120)
    assert lab.wait(queued["scan_id"], *DONE)["status"] == "CANCELLED"
    with lab.db.sync_session() as s:
        assert not s.scalars(
            select(AgentExecution)
            .join(ScanJob, ScanJob.scan_pk == AgentExecution.scan_pk)
            .where(ScanJob.status == "cancelled")
        ).all()


def test_cancelling_a_running_scan_stops_it_between_agents(lab: Lab) -> None:
    lab.delay_s[0] = 0.5
    scan = start_scan(lab)
    lab.wait(scan["scan_id"], ScanStatus.RUNNING, ScanStatus.WAITING_FOR_APPROVAL)
    response = lab.client.post(f"/api/v1/scans/{scan['scan_id']}/cancel", headers=lab.h("alice"))
    assert response.status_code == 202 and response.json()["cancel_requested"] is True
    final = lab.wait(scan["scan_id"], *DONE, ScanStatus.WAITING_FOR_APPROVAL, timeout=60)
    assert final["phase"] == "cancelled"
    assert final["status"] == "CANCELLED", (
        final["error_code"],
        final["error_message"],
        final["cancel_requested"],
    )
    lab.delay_s[0] = 0.0
    assert (
        lab.client.post(
            f"/api/v1/scans/{scan['scan_id']}/cancel", headers=lab.h("alice")
        ).status_code
        == 409
    )


def test_only_the_creator_or_an_admin_can_cancel(lab: Lab) -> None:
    scan = _run_to_approval(lab)
    lab.add_user("carol", lab_role("analyst"))
    assert (
        lab.client.post(
            f"/api/v1/scans/{scan['scan_id']}/cancel", headers=lab.h("carol")
        ).status_code
        == 403
    )
    assert (
        lab.client.post(
            f"/api/v1/scans/{scan['scan_id']}/cancel", headers=lab.h("admin")
        ).status_code
        == 202
    )


def test_an_agent_failure_fails_the_scan_with_a_reason(make_lab) -> None:  # type: ignore[no-untyped-def]
    lab = make_lab(brain=MockCrewBrain(garbage={"API Architecture Analyst": 99}))
    scan = start_scan(lab)
    failed = lab.wait(scan["scan_id"], *DONE, ScanStatus.WAITING_FOR_APPROVAL)
    assert failed["status"] == "FAILED" and failed["error_code"]
    agents = lab.client.get(
        f"/api/v1/scans/{scan['scan_id']}/agents", headers=lab.h("viewer")
    ).json()
    assert agents and all(a["status"] == "failed" and a["error_code"] for a in agents)
    # what the failed runs consumed is recorded too (run id, models, metrics); the scripted
    # test model emits no LLM-call events, so the guardrail counter is the observable part
    assert all(
        a["run_id"] and a["models"] and a["metrics"].get("guardrail_failures", 0) >= 1
        for a in agents
    )
    flow = lab.client.get(
        f"/api/v1/scans/{scan['scan_id']}/workflow", headers=lab.h("viewer")
    ).json()
    recon = flow["agents"][0]
    assert recon["status"] == "failed" and recon["error"]["code"] == "guardrail_rejected"
    assert (
        lab.client.get(f"/api/v1/reports/{scan['scan_id']}", headers=lab.h("viewer")).json()[
            "error"
        ]
        == "no_report"
    )


def test_lab_targets_plan_but_cannot_execute_without_the_gateway(lab: Lab) -> None:
    spec = lab.client.post(
        "/api/v1/specifications/import",
        headers=lab.h("alice"),
        json={
            "target_id": "juice-shop",
            "name": "mock.yaml",
            "content": (__import__("conftest").MOCK_SPEC).read_text(),
        },
    ).json()
    created = lab.client.post(
        "/api/v1/scans",
        headers=lab.h("alice"),
        json={"target_id": "juice-shop", "specification_id": spec["id"]},
    ).json()
    assert created["execution_mode"] == "lab"
    scan = lab.wait(created["scan_id"], ScanStatus.WAITING_FOR_APPROVAL, *DONE)
    assert scan["status"] == "WAITING_FOR_APPROVAL"
    _approve(lab, scan)
    final = lab.wait(scan["scan_id"], *DONE)
    assert final["status"] == "FAILED" and final["error_code"] in (
        "lab_execution_disabled",
        "workflow_error",
        "stage_failed",
    )
    assert "LAB-" in (final["error_message"] or "")


def test_comparison_with_zap_alerts_for_the_same_target(lab: Lab) -> None:
    with lab.db.sync_session() as s:  # ZAP observed a BOLA-type issue on the same endpoint
        target_pk = s.execute(
            text("SELECT id FROM targets WHERE target_id='mock-library'")
        ).scalar()
        run = ZapScanRun(
            run_id="zap-1",
            target_pk=target_pk,
            started_at=__import__("datetime").datetime.now(__import__("datetime").UTC),
            finished_at=__import__("datetime").datetime.now(__import__("datetime").UTC),
            requested=1,
            sent=1,
            refused=0,
            failed=0,
            report={},
        )
        run.alerts = [
            ZapAlert(
                target_pk=target_pk,
                alert_ref="Z01",
                plugin_id=40033,
                name="Insecure Direct Object Reference",
                risk="high",
                confidence="medium",
                cwe_id=639,
                wasc_id=None,
                method="GET",
                path="/api/members/2",
                param=None,
                occurrences=1,
                attack_used=False,
                evidence_snippet=None,
                description="-",
                solution="-",
            ),
            ZapAlert(
                target_pk=target_pk,
                alert_ref="Z02",
                plugin_id=10038,
                name="CSP Header Not Set",
                risk="medium",
                confidence="high",
                cwe_id=693,
                wasc_id=None,
                method="GET",
                path="/",
                param=None,
                occurrences=1,
                attack_used=False,
                evidence_snippet=None,
                description="-",
                solution="-",
            ),
        ]
        s.add(run)
        s.commit()
    scan = _run_to_approval(lab)
    _approve(lab, scan)
    lab.wait(scan["scan_id"], *DONE)
    comparison = lab.client.get(
        f"/api/v1/reports/{scan['scan_id']}", headers=lab.h("viewer")
    ).json()["comparison"]
    assert comparison["zap_alerts"] == 2
    assert any(
        m["category"] == "API1:2023" and "Insecure Direct Object Reference" in m["zap_alerts"]
        for m in comparison["matched"]
    )
    assert any(
        z["name"] == "CSP Header Not Set" and not z["on_scanned_endpoint"]
        for z in comparison["zap_only"]
    )


def lab_role(name: str):  # type: ignore[no-untyped-def]
    from aisec_api.db.models import Role

    return Role(name)


def test_a_failed_stage_shows_its_agent_as_failed_even_if_a_later_batch_succeeded(make_lab) -> None:  # type: ignore[no-untyped-def]
    # Regression (real scan): test-design batch 1 failed, batch 2 succeeded, the stage failed
    # (1/2 batches > limit) but the monitoring view showed the agent as "succeeded".
    lab = make_lab(
        brain=MockCrewBrain(garbage={"Security Test Designer": 3}),
        settings_update={"analysis_batch_size": 2, "stage_max_attempts": 1},
    )
    scan = start_scan(lab)
    failed = lab.wait(scan["scan_id"], *DONE, ScanStatus.WAITING_FOR_APPROVAL)
    assert failed["status"] == "FAILED"
    runs = [
        a["status"]
        for a in lab.client.get(
            f"/api/v1/scans/{scan['scan_id']}/agents", headers=lab.h("viewer")
        ).json()
        if a["agent_key"] == "test_designer"
    ]
    assert runs == ["failed", "succeeded"]  # the scenario under test
    flow = lab.client.get(
        f"/api/v1/scans/{scan['scan_id']}/workflow", headers=lab.h("viewer")
    ).json()
    designer = next(a for a in flow["agents"] if a["key"] == "test_designer")
    assert designer["status"] == "failed" and designer["failed_runs"] == 1
    assert designer["error"]["code"] == "guardrail_rejected"
    assert {a["key"]: a["status"] for a in flow["agents"]}["payload_validator"] == "not_run"
