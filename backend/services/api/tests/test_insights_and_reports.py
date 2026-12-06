"""UI read models, the AI-vs-ZAP comparison and the JSON/PDF reports (real app, real PostgreSQL).

Scans here run the simulated mock lab with a scripted model: they test the mechanics. Their
results are labelled simulated by the API, which is exactly what these tests check.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from conftest import Lab, start_scan
from fastapi.testclient import TestClient

from aisec_api.db.models import ScanStatus
from aisec_api.reporting import pdf

DONE = (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED)
AGENT_KEYS = [
    "recon",
    "security_analyst",
    "test_designer",
    "payload_validator",
    "executor",
    "result_analyzer",
    "report_generator",
]


def _completed_scan(lab: Lab) -> str:
    scan = start_scan(lab)
    waiting = lab.wait(scan["scan_id"], ScanStatus.WAITING_FOR_APPROVAL, *DONE)
    lab.client.post(
        f"/api/v1/scans/{scan['scan_id']}/approval",
        headers=lab.h("bob"),
        json={"decision": "approved", "plan_sha256": waiting["approval_request"]["plan_sha256"]},
    )
    assert lab.wait(scan["scan_id"], *DONE)["status"] == "COMPLETED"
    return scan["scan_id"]


def test_agent_catalog_lists_the_seven_agents_with_roles(lab: Lab) -> None:
    catalog = lab.client.get("/api/v1/agents", headers=lab.h("viewer")).json()
    assert [a["key"] for a in catalog] == AGENT_KEYS
    assert all(a["role"] and a["goal"] and a["title"] for a in catalog)
    assert catalog[0]["role"] == "API Architecture Analyst"


def test_workflow_shows_all_agents_and_the_approval_state(lab: Lab) -> None:
    scan = start_scan(lab)
    lab.wait(scan["scan_id"], ScanStatus.WAITING_FOR_APPROVAL, *DONE)
    flow = lab.client.get(
        f"/api/v1/scans/{scan['scan_id']}/workflow", headers=lab.h("viewer")
    ).json()
    assert [a["key"] for a in flow["agents"]] == AGENT_KEYS
    status = {a["key"]: a["status"] for a in flow["agents"]}
    assert {status[k] for k in AGENT_KEYS[:4]} == {"succeeded"}
    assert {status[k] for k in AGENT_KEYS[4:]} == {"waiting"}
    assert flow["approval"]["status"] == "awaiting_human_approval"
    assert flow["simulated"] is True
    recon = flow["agents"][0]
    assert recon["role"] and recon["started_at"] and recon["duration_s"] is not None
    assert "endpoints inventoried" in recon["output_summary"]


def test_completed_workflow_dashboard_analysis_and_export(lab: Lab) -> None:
    scan_id = _completed_scan(lab)
    flow = lab.client.get(f"/api/v1/scans/{scan_id}/workflow", headers=lab.h("viewer")).json()
    assert flow["approval"]["status"] == "approved" and flow["approval"]["approved_by"] == "bob"
    assert {a["status"] for a in flow["agents"]} == {"succeeded"}
    assert all(a["output_summary"] for a in flow["agents"])

    board = lab.client.get("/api/v1/dashboard", headers=lab.h("viewer")).json()
    assert board["scans"]["by_status"]["COMPLETED"] == 1
    assert board["findings_by_severity"]["simulated"] and not board["findings_by_severity"]["lab"]
    assert board["recent_scans"][0]["execution_mode"] == "simulated"

    analysis = lab.client.get(f"/api/v1/scans/{scan_id}/analysis", headers=lab.h("viewer")).json()
    assert analysis["inventory"] and analysis["risks"] and analysis["scenarios"]
    assert all(s["validation_status"] != "pending" for s in analysis["scenarios"])

    export = lab.client.get(f"/api/v1/scans/{scan_id}/export", headers=lab.h("viewer")).json()
    assert export["scan"]["simulated"] is True
    assert {
        "endpoints",
        "agents",
        "scenarios",
        "test_results",
        "evidence",
        "vulnerabilities",
    } <= set(export)
    assert export["vulnerabilities"] and export["test_results"]


def test_specification_detail_lists_endpoints(lab: Lab) -> None:
    spec = start_scan(lab)["specification_id"]
    body = lab.client.get(f"/api/v1/specifications/{spec}", headers=lab.h("viewer")).json()
    assert body["target_id"] == "mock-library" and len(body["endpoints"]) == 5
    assert lab.client.get("/api/v1/specifications/999", headers=lab.h("viewer")).status_code == 404


# -- comparison ---------------------------------------------------------------------------------


def test_ground_truth_and_verification_state_are_exposed(lab: Lab) -> None:
    gt = lab.client.get(
        "/api/v1/evaluation/ground-truth/library-lab", headers=lab.h("viewer")
    ).json()
    assert gt["completeness"] == "complete" and len(gt["units"]) == 12  # 7 + 5 controls
    assert {u["kind"] for u in gt["units"]} == {"vulnerability", "negative_control"}
    assert all("verified" in u for u in gt["units"])
    assert (
        lab.client.get(
            "/api/v1/evaluation/ground-truth/mock-library", headers=lab.h("viewer")
        ).status_code
        == 404
    )


def test_comparison_uses_only_stored_results(lab: Lab) -> None:
    viewer = lab.h("viewer")
    before = lab.client.get("/api/v1/evaluation/targets/library-lab", headers=viewer).json()
    assert before["available"] is True
    assert before["systems"]["zap"] == {
        "available": False,
        "reason": "no ZAP run stored for this target",
    }
    assert before["systems"]["ai"]["available"] is False  # nothing is ever filled in

    run = lab.client.post(
        "/api/v1/zap/targets/library-lab/passive-scan",
        headers=lab.h("alice"),
        json={"paths": ["/api/books", "/api/members/1"], "scan_id": "zap-lib-1"},
    ).json()
    assert run["sent"] == 2 and lab.zap.sessions == 1  # a fresh ZAP session by default
    after = lab.client.get("/api/v1/evaluation/targets/library-lab", headers=viewer).json()
    zap = after["systems"]["zap"]
    assert zap["available"] and zap["run_id"] == "zap-lib-1" and zap["provenance"] == "lab"
    c = zap["confusion"]
    assert c["tp"] + c["fn"] == 7  # every ground-truth vulnerability is accounted for
    assert c["tn"] + c["untested_negatives"] + c["fp"] >= 1
    assert set(zap["scores"]) >= {"precision", "recall", "f1"}
    assert after["distribution"]["API8:2023"]["ground_truth"] == 4  # LIB-04 to LIB-07

    detail = lab.client.get("/api/v1/zap/targets/library-lab/runs/zap-lib-1", headers=viewer).json()
    assert detail["sent"] == 2 and detail["alerts"] and detail["observations"]


def test_simulated_targets_have_no_experimental_comparison(lab: Lab) -> None:
    scan_id = _completed_scan(lab)
    body = lab.client.get(
        f"/api/v1/evaluation/targets/mock-library?scan_id={scan_id}", headers=lab.h("viewer")
    ).json()
    assert body["available"] is False and "simulated" in body["reason"]


def test_ai_column_requires_a_completed_scan_of_the_same_target(lab: Lab) -> None:
    scan = start_scan(lab)
    response = lab.client.get(
        f"/api/v1/evaluation/targets/library-lab?scan_id={scan['scan_id']}", headers=lab.h("viewer")
    )
    assert response.status_code == 404  # a mock-library scan is not a library-lab scan


# -- reports -------------------------------------------------------------------------------------

SECTIONS = {
    "executive_summary",
    "target",
    "agent_workflow",
    "security_findings",
    "evidence",
    "zap_results",
    "comparative_evaluation",
    "recommendations",
}


def test_json_report_has_every_section_and_is_labelled_simulated(lab: Lab) -> None:
    scan_id = _completed_scan(lab)
    response = lab.client.get(f"/api/v1/reports/{scan_id}/document", headers=lab.h("viewer"))
    assert response.status_code == 200 and "attachment" in response.headers["content-disposition"]
    doc = response.json()
    assert SECTIONS <= set(doc)
    assert doc["provenance"]["simulated"] is True and "SIMULATED" in doc["provenance"]["notice"]
    assert doc["executive_summary"]["from_report_agent"] is True
    assert doc["security_findings"] and doc["recommendations"]
    assert all(
        e["ref"] in {r for f in doc["security_findings"] for r in f["evidence_refs"]}
        for e in doc["evidence"]
    )
    assert len(doc["agent_workflow"]["agents"]) == 7
    events = lab.client.get(
        f"/api/v1/audit-logs?action=report.exported&resource_id={scan_id}", headers=lab.h("admin")
    ).json()
    assert events and events[0]["details"]["format"] == "json"


def test_pdf_report_is_generated(lab: Lab) -> None:
    scan_id = _completed_scan(lab)
    response = lab.client.get(f"/api/v1/reports/{scan_id}/pdf", headers=lab.h("viewer"))
    assert response.status_code == 200 and response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF-") and len(response.content) > 5000
    if target := os.environ.get("AISEC_SAVE_PDF"):  # for a visual check of the layout
        Path(target).write_bytes(response.content)


def test_an_unfinished_scan_gets_an_honest_partial_report(lab: Lab) -> None:
    scan = start_scan(lab)
    lab.wait(scan["scan_id"], ScanStatus.WAITING_FOR_APPROVAL, *DONE)
    doc = lab.client.get(
        f"/api/v1/reports/{scan['scan_id']}/document", headers=lab.h("viewer")
    ).json()
    assert doc["provenance"]["completed"] is False
    assert doc["executive_summary"]["from_report_agent"] is False
    assert doc["security_findings"] == []
    assert (
        lab.client.get(
            f"/api/v1/reports/{scan['scan_id']}/pdf", headers=lab.h("viewer")
        ).status_code
        == 200
    )


def test_pdf_escapes_hostile_target_content() -> None:
    hostile = '<script>alert(1)</script> <para>&amp; <font name="x">' + chr(0x1F600) + chr(0x202E)
    doc: dict[str, Any] = {
        "scan_id": "scan-x",
        "generated_at": "now",
        "provenance": {
            "simulated": False,
            "notice": hostile,
            "scan_status": "COMPLETED",
            "completed": True,
        },
        "executive_summary": {"text": hostile, "findings_by_severity": {"high": 1}},
        "target": {
            "name": hostile,
            "target_id": "t",
            "base_url": hostile,
            "environment": "lab",
            "execution_mode": "lab",
            "scope": {"allowed_hosts": [hostile]},
            "endpoints": [],
            "authorization": {
                "authorization_id": "a",
                "authorized_by": hostile,
                "valid_from": "x",
                "valid_until": "y",
                "allowed_categories": ["API1:2023"],
            },
        },
        "agent_workflow": {
            "agents": [
                {
                    "step": 1,
                    "title": hostile,
                    "status": "failed",
                    "duration_s": 1.0,
                    "llm_calls": 1,
                    "output_summary": hostile,
                    "error": {"code": "x", "message": hostile},
                }
            ],
            "approval": {"status": "approved", "decision": None},
            "executor_fallback": None,
        },
        "security_findings": [
            {
                "ref": "F01",
                "severity": "high",
                "category": "API1:2023",
                "method": "GET",
                "path": hostile,
                "classification": "confirmed",
                "cvss_score": 7.1,
                "title": hostile,
                "reasoning": hostile,
                "remediation": hostile,
                "test_refs": ["TC01"],
                "evidence_refs": ["X01"],
            }
        ],
        "evidence": [
            {"ref": "X01", "kind": "test", "status_code": 200, "response_excerpt": hostile * 50}
        ],
        "zap_results": {"available": False, "reason": hostile},
        "comparative_evaluation": {"available": False, "reason": hostile},
        "recommendations": [{"priority": "high", "action": hostile, "finding_refs": ["F01"]}],
    }
    assert pdf.render(doc).startswith(b"%PDF-")


# -- the compiled user interface ------------------------------------------------------------------


@pytest.fixture
def ui_client(make_lab, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:  # type: ignore[no-untyped-def]
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>ui</title>")
    (dist / "assets" / "app.js").write_text("console.log('ok')")
    (tmp_path / "secret.txt").write_text("outside the dist folder")
    monkeypatch.setenv("FRONTEND_DIR", str(dist))
    return make_lab().client


def test_the_user_interface_is_served_with_a_spa_fallback(ui_client: TestClient) -> None:
    index = ui_client.get("/")
    assert index.status_code == 200 and "<title>ui</title>" in index.text
    assert "script-src 'self'" in index.headers["content-security-policy"]
    assert ui_client.get("/scans/scan-123").text == index.text  # client-side route
    assert ui_client.get("/assets/app.js").text == "console.log('ok')"
    assert ui_client.get("/api/v1/nothing").status_code == 404  # API paths never fall back
    assert "outside" not in ui_client.get("/../secret.txt").text
    assert "outside" not in ui_client.get("/%2e%2e/secret.txt").text


def test_me_tells_the_interface_what_each_role_may_offer(lab: Lab) -> None:
    viewer = lab.client.get("/api/v1/me", headers=lab.h("viewer")).json()
    assert (
        viewer["role"] == "viewer" and not viewer["can_start_scans"] and not viewer["can_approve"]
    )
    analyst = lab.client.get("/api/v1/me", headers=lab.h("alice")).json()
    assert analyst["can_start_scans"] and not analyst["can_approve"]
    approver = lab.client.get("/api/v1/me", headers=lab.h("bob")).json()
    assert approver["can_approve"] and approver["separate_approver_required"] is True
    assert lab.client.get("/api/v1/me").status_code == 401
