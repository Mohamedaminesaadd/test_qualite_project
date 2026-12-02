"""/api/v1/zap: ZAP restricted to registered lab targets, persisted, active scan refused."""

from __future__ import annotations

from conftest import Lab
from sqlalchemy import func, select

from aisec_api.db.models import ZapAlert, ZapScanRun


def test_zap_health_status_and_alerts(lab: Lab) -> None:
    viewer = lab.h("viewer")
    health = lab.client.get("/api/v1/zap/health", headers=viewer).json()
    assert health["reachable"] is True and health["version"] == "2.16.1"
    status = lab.client.get("/api/v1/zap/targets/juice-shop/status", headers=viewer).json()
    assert status["target_id"] == "juice-shop"
    assert (
        lab.client.get("/api/v1/zap/targets/juice-shop/alerts", headers=viewer).json()["alerts"]
        == []
    )
    assert (
        lab.client.get("/api/v1/zap/targets/mock-library/status", headers=viewer).status_code == 404
    )


def test_passive_scan_is_validated_persisted_and_audited(lab: Lab) -> None:
    response = lab.client.post(
        "/api/v1/zap/targets/juice-shop/passive-scan",
        headers=lab.h("alice"),
        json={"paths": ["/", "/rest/languages", "http://169.254.169.254/"], "scan_id": "zap-api-1"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["sent"], body["refused"], body["run_id"]) == (2, 1, "zap-api-1")
    assert [str(r.url) for r in lab.zap.proxied] == [
        "http://juice-shop.lab:3000/",
        "http://juice-shop.lab:3000/rest/languages",
    ]
    with lab.db.sync_session() as s:
        assert s.scalar(select(func.count()).select_from(ZapScanRun)) == 1
        assert (
            s.scalar(select(func.count()).select_from(ZapAlert))
            == len(body["alerts"]["alerts"])
            > 0
        )
    runs = lab.client.get("/api/v1/zap/targets/juice-shop/runs", headers=lab.h("viewer")).json()
    assert runs[0]["run_id"] == "zap-api-1" and runs[0]["refused"] == 1
    events = lab.client.get(
        "/api/v1/audit-logs?action=zap.passive_scan", headers=lab.h("admin")
    ).json()
    assert events[0]["actor"] == "alice" and events[0]["details"]["refused"] == 1
    assert (
        lab.client.post(
            "/api/v1/zap/targets/juice-shop/passive-scan",
            headers=lab.h("viewer"),
            json={"paths": ["/"]},
        ).status_code
        == 403
    )


def test_passive_scan_input_is_bounded(lab: Lab) -> None:
    def post(body: dict):  # type: ignore[no-untyped-def,type-arg]
        return lab.client.post(
            "/api/v1/zap/targets/juice-shop/passive-scan", headers=lab.h("alice"), json=body
        )

    for body in ({"paths": []}, {"paths": ["/"] * 51}, {"paths": ["/"], "url": "http://evil/"}):
        assert post(body).status_code == 422
    assert lab.zap.proxied == []


def test_active_scan_is_refused_by_default_and_audited(lab: Lab) -> None:
    assert (
        lab.client.post(
            "/api/v1/zap/targets/juice-shop/active-scan",
            headers=lab.h("alice"),
            json={"approver": "alice"},
        ).status_code
        == 403
    )  # admin only
    response = lab.client.post(
        "/api/v1/zap/targets/juice-shop/active-scan",
        headers=lab.h("admin"),
        json={"approver": "admin"},
    )
    assert response.status_code == 403 and response.json()["error"] == "ZAP-ASCAN-DISABLED"
    assert lab.zap.ascans == []
    events = lab.client.get(
        "/api/v1/audit-logs?action=zap.active_scan", headers=lab.h("admin")
    ).json()
    assert events[0]["outcome"] == "denied" and events[0]["details"]["rule"] == "ZAP-ASCAN-DISABLED"


def test_zap_outage_is_a_502(lab: Lab) -> None:
    lab.zap.down = True
    response = lab.client.get("/api/v1/zap/targets/juice-shop/alerts", headers=lab.h("viewer"))
    assert response.status_code == 502 and response.json()["error"] == "zap_unavailable"
    assert lab.client.get("/ready").status_code == 503
