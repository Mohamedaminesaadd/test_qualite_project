"""Authentication, role-based authorization, the audit trail, and no plaintext secrets."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from conftest import BOOTSTRAP_TOKEN, Lab
from sqlalchemy import select, text, update

from aisec_api.db.models import ApiToken, AuditLog, Role

PROTECTED = [
    ("get", "/api/v1/targets"),
    ("post", "/api/v1/targets"),
    ("post", "/api/v1/specifications/import"),
    ("post", "/api/v1/scans"),
    ("get", "/api/v1/scans"),
    ("get", "/api/v1/scans/scan-x"),
    ("get", "/api/v1/scans/scan-x/agents"),
    ("get", "/api/v1/scans/scan-x/findings"),
    ("post", "/api/v1/scans/scan-x/approval"),
    ("post", "/api/v1/scans/scan-x/cancel"),
    ("get", "/api/v1/reports/scan-x"),
    ("get", "/api/v1/audit-logs"),
    ("get", "/api/v1/zap/health"),
]


def test_health_is_public_and_readiness_reports_dependencies(lab: Lab) -> None:
    assert lab.client.get("/health").json() == {"status": "ok"}
    body = lab.client.get("/ready").json()
    assert body["ready"] is True
    assert body["checks"]["database"] is True and body["checks"]["zap"] is True
    assert body["checks"]["ollama"] == "0.16.2"


def test_every_api_endpoint_requires_a_valid_token(lab: Lab) -> None:
    for method, path in PROTECTED:
        for headers in ({}, {"Authorization": "Bearer aisec_wrong"}, {"Authorization": "Basic x"}):
            response = getattr(lab.client, method)(
                path, headers=headers, **({"json": {}} if method == "post" else {})
            )
            assert response.status_code == 401, (method, path, headers)
            assert response.json()["error"] == "unauthorized"
            assert response.headers["x-request-id"]


def test_roles_are_enforced_and_denials_audited(lab: Lab) -> None:
    viewer, analyst = lab.h("viewer"), lab.h("alice")
    assert lab.client.get("/api/v1/targets", headers=viewer).status_code == 200
    assert lab.client.post("/api/v1/scans", headers=viewer, json={}).status_code == 403
    assert (
        lab.client.post("/api/v1/specifications/import", headers=viewer, json={}).status_code == 403
    )
    assert lab.client.post("/api/v1/targets", headers=analyst, json={}).status_code == 403
    assert lab.client.post("/api/v1/scans/s/approval", headers=analyst, json={}).status_code == 403
    assert lab.client.get("/api/v1/audit-logs", headers=analyst).status_code == 403
    logs = lab.client.get("/api/v1/audit-logs?action=authz.denied", headers=lab.h("admin")).json()
    assert {(e["actor"], e["details"]["required"]) for e in logs} >= {
        ("victor", "analyst"),
        ("alice", "admin"),
        ("alice", "approver"),
    }


def test_revoked_and_expired_tokens_are_refused(lab: Lab) -> None:
    token = lab.add_user("temp", Role.VIEWER)
    assert lab.client.get("/api/v1/targets", headers=lab.h("temp")).status_code == 200
    with lab.db.sync_session() as s:
        s.execute(
            update(ApiToken)
            .where(ApiToken.token_prefix == token[:12])
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        s.commit()
    assert lab.client.get("/api/v1/targets", headers=lab.h("temp")).status_code == 401
    with lab.db.sync_session() as s:
        s.execute(
            update(ApiToken)
            .where(ApiToken.token_prefix == token[:12])
            .values(expires_at=None, revoked_at=datetime.now(UTC))
        )
        s.commit()
    assert lab.client.get("/api/v1/targets", headers=lab.h("temp")).status_code == 401


def test_tokens_are_never_stored_in_plaintext(lab: Lab) -> None:
    with lab.db.sync_session() as s:
        rows = s.scalars(select(ApiToken)).all()
        dump = " ".join(str(c) for r in rows for c in (r.token_sha256, r.token_prefix, r.name))
        everything = s.execute(text("SELECT string_agg(t::text, ' ') FROM api_tokens t")).scalar()
    assert len(rows) >= 4
    for token in lab.tokens.values():
        assert token not in dump and token not in (everything or "")
    assert BOOTSTRAP_TOKEN not in (everything or "")
    assert all(len(r.token_sha256) == 64 for r in rows)


def test_audit_log_is_hash_chained_and_tamper_evident(lab: Lab) -> None:
    lab.client.get("/api/v1/targets")  # an auth failure: audited
    admin = lab.h("admin")
    verdict = lab.client.get("/api/v1/audit-logs/verify", headers=admin).json()
    assert verdict["ok"] is True and verdict["rows"] >= 2
    actions = {e["action"] for e in lab.client.get("/api/v1/audit-logs", headers=admin).json()}
    assert {"system.started", "auth.failed"} <= actions
    with lab.db.sync_session() as s:  # someone edits history directly in the database
        s.execute(
            update(AuditLog).where(AuditLog.action == "auth.failed").values(outcome="success")
        )
        s.commit()
    verdict = lab.client.get("/api/v1/audit-logs/verify", headers=admin).json()
    assert verdict["ok"] is False and "modified" in verdict["message"]


def test_audit_details_never_contain_tokens(lab: Lab) -> None:
    lab.client.get("/api/v1/targets", headers={"Authorization": f"Bearer {lab.tokens['alice']}x"})
    with lab.db.sync_session() as s:
        blob = (
            s.execute(text("SELECT string_agg(details::text, ' ') FROM audit_logs")).scalar() or ""
        )
    assert all(token not in blob for token in lab.tokens.values())


def test_errors_carry_a_request_id_and_no_internals(lab: Lab) -> None:
    response = lab.client.get(
        "/api/v1/scans/does-not-exist", headers={**lab.h("viewer"), "X-Request-ID": "req-12345678"}
    )
    assert response.status_code == 404
    assert response.json() == {
        "error": "not_found",
        "message": "scan 'does-not-exist' not found",
        "request_id": "req-12345678",
    }
    assert response.headers["x-request-id"] == "req-12345678"
