"""GET/POST /api/v1/targets: only validated laboratory targets can exist."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from conftest import Lab


def _target(**overrides: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    body: dict[str, Any] = {
        "target_id": "crapi",
        "name": "OWASP crAPI (lab)",
        "base_url": "http://crapi.lab:8888/",
        "allowed_hosts": ["crapi.lab"],
        "allowed_ports": [8888],
        "lab_networks": ["10.77.0.0/24"],
        "host_addresses": {"crapi.lab": ["10.77.0.30"]},
        "path_prefixes": ["/identity", "/workshop"],
        "authorization": {
            "valid_from": (now - timedelta(minutes=1)).isoformat(),
            "valid_until": (now + timedelta(days=7)).isoformat(),
        },
    }
    body.update(overrides)
    return body


def test_registry_and_demo_targets_are_listed(lab: Lab) -> None:
    targets = {
        t["target_id"]: t for t in lab.client.get("/api/v1/targets", headers=lab.h("viewer")).json()
    }
    assert set(targets) == {"juice-shop", "dvwa", "library-lab", "mock-library"}
    assert (
        targets["juice-shop"]["source"] == "registry"
        and targets["juice-shop"]["execution_mode"] == "lab"
    )
    assert targets["mock-library"]["execution_mode"] == "simulated"
    assert all(t["environment"] == "lab" and t["active"] for t in targets.values())
    assert "/setup.php" in targets["dvwa"]["excluded_paths"]


def test_admin_registers_a_lab_target(lab: Lab) -> None:
    response = lab.client.post("/api/v1/targets", headers=lab.h("admin"), json=_target())
    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["target_id"], body["source"], body["execution_mode"]) == ("crapi", "api", "lab")
    assert body["created_by"] == "admin" and body["authorized_by"] == "admin"
    assert "crapi" in {
        t["target_id"] for t in lab.client.get("/api/v1/targets", headers=lab.h("viewer")).json()
    }
    events = lab.client.get(
        "/api/v1/audit-logs?action=target.created", headers=lab.h("admin")
    ).json()
    assert events[0]["resource_id"] == "crapi"
    assert (
        lab.client.post("/api/v1/targets", headers=lab.h("admin"), json=_target()).status_code
        == 409
    )


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"lab_networks": ["8.8.8.0/24"], "host_addresses": {}}, "target_not_lab"),
        ({"lab_networks": ["10.0.0.0/8"], "host_addresses": {}}, "target_not_lab"),
        ({"base_url": "http://evil.example/"}, "target_not_lab"),
        ({"host_addresses": {"crapi.lab": ["192.168.1.10"]}}, "target_not_lab"),
        ({"allowed_methods": ["GET", "TRACE"]}, "target_not_lab"),
        ({"lab_networks": ["10.77.1.0/24"], "host_addresses": {}}, "target_network_denied"),  # core
        ({"lab_networks": ["10.77.3.0/24"], "host_addresses": {}}, "target_network_denied"),  # llm
    ],
)
def test_non_lab_or_platform_targets_are_rejected(lab: Lab, overrides: dict, code: str) -> None:  # type: ignore[type-arg]
    response = lab.client.post("/api/v1/targets", headers=lab.h("admin"), json=_target(**overrides))
    assert response.status_code == 422, response.text
    assert response.json()["error"] == code


@pytest.mark.parametrize(
    "extra",
    [{"environment": "production"}, {"password": "secret"}, {"credentials": {"user": "x"}}],
)
def test_unknown_fields_and_credentials_are_refused(lab: Lab, extra: dict) -> None:  # type: ignore[type-arg]
    assert (
        lab.client.post(
            "/api/v1/targets", headers=lab.h("admin"), json=_target(**extra)
        ).status_code
        == 422
    )


def test_authorization_window_must_be_ordered(lab: Lab) -> None:
    now = datetime.now(UTC)
    bad = {"valid_from": now.isoformat(), "valid_until": (now - timedelta(days=1)).isoformat()}
    assert (
        lab.client.post(
            "/api/v1/targets", headers=lab.h("admin"), json=_target(authorization=bad)
        ).status_code
        == 422
    )
