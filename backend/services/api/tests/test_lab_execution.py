"""Lab execution through the API: approval, gate, controlled executor, last hop via ZAP proxy.

No network: the lab application is an ``httpx.MockTransport`` and the LLM is scripted.
These runs exercise the plumbing only; they are not experimental results.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from conftest import REPO, Lab
from pydantic import SecretStr

from aisec_api.db.models import ScanStatus
from aisec_worker.catalogue import load_catalogue
from aisec_worker.enforcement import CredentialVault, SyntheticAccount, verify
from aisec_worker.enforcement.attestation import (
    REQUIRED_MODULES,
    SelfTestAttestation,
    enforcement_sha256,
    write_attestation,
)
from aisec_worker.enforcement.attestation import tests_sha256 as suite_sha256

MakeLab = Callable[..., Lab]
DONE = (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED)
SPEC = REPO / "evaluation" / "specs" / "library-lab-openapi.yaml"


def _library(seen: list[httpx.Request]):  # type: ignore[no-untyped-def]
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path, method = request.url.path, request.method
        if path.startswith("/api/members/") and method == "GET":
            member = int(path.rsplit("/", 1)[1]) if path.rsplit("/", 1)[1].isdigit() else 0
            return httpx.Response(
                200, json={"id": member, "email": "m@library.lab", "passwordHash": "$2b$10$x"}
            )
        if path.startswith("/api/members/") and method == "PATCH":
            body = json.loads(request.read() or b"{}")
            return httpx.Response(200, json={"id": 1, "role": body.get("role", "member")})
        if path == "/api/books" and "'" in request.url.params.get("search", ""):
            return httpx.Response(500, text='SQLITE_ERROR: near "\'": syntax error')
        if path == "/api/admin/reports":
            return httpx.Response(403, json={"error": "forbidden"})
        if path == "/api/auth/login":
            return httpx.Response(401, json={"error": "invalid credentials"})
        return httpx.Response(200, json=[{"id": 1, "title": "Dune"}])

    return handler


def _lab_settings(tmp_path: Path, **extra: Any) -> dict[str, Any]:
    attestation = tmp_path / "attestation.json"
    write_attestation(
        attestation,
        SelfTestAttestation(
            enforcement_sha256=enforcement_sha256(),
            tests_sha256=suite_sha256(),
            catalogue_sha256=load_catalogue().sha256,
            passed=500,
            failed=0,
            errors=0,
            skipped=0,
            exit_code=0,
            modules_passed=list(REQUIRED_MODULES),
            created_at="2026-12-02T12:00:00Z",  # type: ignore[arg-type]
        ),
    )
    key = CredentialVault.generate_key()
    vault = CredentialVault(key)
    for n in (1, 2):
        vault.add(
            SyntheticAccount(
                profile=f"user_{'ab'[n - 1]}",
                username=f"member{n}@library.lab",
                secret=f"lib_synthetic_token_{n}_0123456789",  # type: ignore[arg-type]
                object_id=str(n),
            )
        )
    vault.save(tmp_path / "vault.json")
    return {
        "lab_execution_enabled": True,
        "security_attestation_path": attestation,
        "audit_log_path": tmp_path / "audit.jsonl",
        "credential_vault_path": tmp_path / "vault.json",
        "credential_vault_key": SecretStr(key),
        **extra,
    }


def _scan(lab: Lab) -> dict[str, Any]:
    spec = lab.client.post(
        "/api/v1/specifications/import",
        headers=lab.h("alice"),
        json={"target_id": "library-lab", "name": SPEC.name, "content": SPEC.read_text()},
    )
    assert spec.status_code == 201, spec.text
    created = lab.client.post(
        "/api/v1/scans",
        headers=lab.h("alice"),
        json={"target_id": "library-lab", "specification_id": spec.json()["id"]},
    )
    assert created.status_code in (201, 202), created.text
    assert created.json()["execution_mode"] == "lab"
    waiting = lab.wait(created.json()["scan_id"], ScanStatus.WAITING_FOR_APPROVAL, *DONE)
    assert waiting["status"] == "WAITING_FOR_APPROVAL", waiting.get("error_message")
    return waiting


def _approve(lab: Lab, scan: dict[str, Any]) -> dict[str, Any]:
    response = lab.client.post(
        f"/api/v1/scans/{scan['scan_id']}/approval",
        headers=lab.h("bob"),
        json={"decision": "approved", "plan_sha256": scan["approval_request"]["plan_sha256"]},
    )
    assert response.status_code in (200, 202), response.text
    return lab.wait(scan["scan_id"], *DONE)


def test_an_approved_lab_scan_executes_only_through_the_controlled_executor(
    make_lab: MakeLab, tmp_path: Path
) -> None:
    seen: list[httpx.Request] = []
    lab = make_lab(
        settings_update=_lab_settings(tmp_path, zap_proxy_url="http://10.77.2.20:8080"),
        lab_transport=httpx.MockTransport(_library(seen)),
    )
    scan = _scan(lab)
    assert seen == [], "nothing is sent before the human approval"

    final = _approve(lab, scan)
    assert final["status"] == "COMPLETED", final.get("error_message")
    assert seen, "approved tests reached the lab"
    for request in seen:  # proxy mode: the request names the registered host, never an IP
        assert (request.url.host, request.url.port) == ("library.lab", 8080)
        assert request.url.path.startswith("/api/")
        assert request.headers["x-aisec-scan"] == scan["scan_id"]

    ok, message = verify(tmp_path / "audit.jsonl")
    assert ok, message
    records = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    sent = [r for r in records if r.get("event") == "request.sent"]
    assert sent and all(str(r["details"]["address"]).startswith("proxy:") for r in sent)
    assert not any("lib_synthetic_token" in line for line in map(json.dumps, records))

    workflow = lab.client.get(
        f"/api/v1/scans/{scan['scan_id']}/workflow", headers=lab.h("viewer")
    ).json()
    assert workflow["execution_mode"] == "lab" and workflow["simulated"] is False
    assert all(a["status"] == "succeeded" for a in workflow["agents"])
    evaluation = lab.client.get(
        f"/api/v1/evaluation/targets/library-lab?scan_id={scan['scan_id']}",
        headers=lab.h("viewer"),
    ).json()
    assert evaluation["systems"]["ai"]["available"] is True
    assert evaluation["systems"]["ai"]["provenance"] == "lab"


def test_without_the_zap_proxy_an_approved_lab_scan_sends_nothing(
    make_lab: MakeLab, tmp_path: Path
) -> None:
    lab = make_lab(settings_update=_lab_settings(tmp_path, zap_proxy_url=None))
    final = _approve(lab, _scan(lab))
    assert final["status"] == "FAILED"
    assert "LAB-NO-GATEWAY" in (final["error_message"] or "")


def test_with_the_gate_closed_an_approved_lab_scan_sends_nothing(
    make_lab: MakeLab, tmp_path: Path
) -> None:
    seen: list[httpx.Request] = []
    lab = make_lab(
        settings_update=_lab_settings(tmp_path, lab_execution_enabled=False),
        lab_transport=httpx.MockTransport(_library(seen)),
    )
    final = _approve(lab, _scan(lab))
    assert final["status"] == "FAILED" and "LAB-DISABLED" in (final["error_message"] or "")
    assert seen == []


def test_a_stale_attestation_keeps_the_gate_closed(make_lab: MakeLab, tmp_path: Path) -> None:
    seen: list[httpx.Request] = []
    settings = _lab_settings(tmp_path)
    data = json.loads(settings["security_attestation_path"].read_text())
    data["enforcement_sha256"] = "0" * 64  # enforcement code changed since the self-test
    settings["security_attestation_path"].write_text(json.dumps(data))
    lab = make_lab(settings_update=settings, lab_transport=httpx.MockTransport(_library(seen)))
    final = _approve(lab, _scan(lab))
    assert final["status"] == "FAILED" and "LAB-ATTESTATION" in (final["error_message"] or "")
    assert seen == []
