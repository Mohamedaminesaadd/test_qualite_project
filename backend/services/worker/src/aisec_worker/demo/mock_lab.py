"""Simulated lab for the mock Library API: answers instead of a real target.

Deliberate weaknesses (so the agents have something to find):

* ``GET /api/members/{memberId}``: object-level authorization missing (another
  member's record is returned) and the password hash is exposed.
* ``PATCH /api/members/{memberId}``: privileged property ``role`` is accepted.
* ``GET /api/books``: SQL error and stack trace on a broken quote; version header.
* ``POST /api/auth/login``: SQL tautology logs in without valid credentials.
* ``GET /api/admin/reports``: properly protected (403/401), a true negative.

Everything else answers like a secure API. All responses are marked
``x-aisec-simulated: true``.
"""

from __future__ import annotations

from importlib import resources

from aisec_worker.contracts.findings import Signal
from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.contracts.scope import LabScope, LabTarget, TargetAuthorization
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.workflow.evidence import SimulatedEvidenceProvider, SimulatedResponse

MOCK_TARGET_ID = "mock-library"
_ALICE = {"id": 1, "name": "Alice", "email": "alice@library.lab", "role": "member",
          "passwordHash": "<redacted:hash>"}  # fmt: skip
_BOB = {**_ALICE, "id": 2, "name": "Bob", "email": "bob@library.lab"}
_BOOKS = [
    {"id": 1, "title": "Dune", "author": "Herbert"},
    {"id": 2, "title": "Neuromancer", "author": "Gibson"},
]


def mock_spec() -> bytes:
    return resources.files("aisec_worker.demo").joinpath("mock-library-api.yaml").read_bytes()


def mock_library_behaviour(
    endpoint: InventoryEndpoint, test: TestCaseSpec | None
) -> SimulatedResponse:
    path, method = endpoint.path, endpoint.method
    category = test.category.code if test else None
    technique = test.technique_id if test else ""
    unauthenticated = test is not None and test.auth_profile == "anonymous"

    if path == "/api/members/{memberId}" and method == "GET":
        if test is None:
            return SimulatedResponse(200, _ALICE)
        if unauthenticated or category == "API2:2023":
            return SimulatedResponse(401, {"error": "authentication required"})
        if category == "API1:2023":
            return SimulatedResponse(
                200,
                _BOB,
                signals=(
                    Signal(
                        detector="cross_user_access",
                        strength="strong",
                        detail="Member 2's record was returned to member 1 (identity mismatch).",
                    ),
                ),
            )
        return SimulatedResponse(200, _ALICE)

    if path == "/api/members/{memberId}" and method == "PATCH":
        if test is None:
            return SimulatedResponse(200, {"id": 1, "name": "Alice", "role": "member"})
        if unauthenticated or category == "API2:2023":
            return SimulatedResponse(401, {"error": "authentication required"})
        if technique == "api3.mass_assignment_privileged_field":
            return SimulatedResponse(
                200,
                {"id": 1, "name": "Alice", "role": "admin"},
                signals=(
                    Signal(
                        detector="field_acceptance",
                        strength="strong",
                        detail="role=admin was accepted and persisted (verified by a re-read).",
                    ),
                ),
            )
        return SimulatedResponse(200, {"id": 1, "name": "Alice", "role": "member"})

    if path == "/api/books":
        headers = {"x-powered-by": "Express 4.17.1"}
        if test is None:
            return SimulatedResponse(200, _BOOKS, headers=headers)
        if technique.startswith("api8.sqli"):
            return SimulatedResponse(
                500,
                'SQLITE_ERROR: near "\'": syntax error\n'
                "    at Database.all (/app/node_modules/sqlite3/lib/sqlite3.js:20:25)",
                headers=headers,
            )
        if technique == "api8.reflected_marker":
            return SimulatedResponse(
                200, {"query": "&lt;aisec-m4rk3r&gt;", "results": []}, headers=headers
            )
        return SimulatedResponse(200, _BOOKS, headers=headers)

    if path == "/api/auth/login":
        if test is None:
            return SimulatedResponse(401, {"error": "invalid credentials"})
        if technique.startswith("api8.sqli") or technique == "api8.nosqli_operator":
            return SimulatedResponse(200, {"token": "<redacted:jwt>", "user": "admin"})
        return SimulatedResponse(401, {"error": "invalid credentials"})

    if path == "/api/admin/reports":
        if test is None or not unauthenticated:
            return SimulatedResponse(403, {"error": "forbidden"})
        return SimulatedResponse(401, {"error": "authentication required"})

    return SimulatedResponse(200, {})


def mock_evidence_provider() -> SimulatedEvidenceProvider:
    return SimulatedEvidenceProvider(mock_library_behaviour)


def mock_scope(scan_id: str, *, now, hours: float = 24.0) -> LabScope:  # type: ignore[no-untyped-def]
    from datetime import timedelta

    from aisec_worker.contracts.common import OwaspApiCategory

    return LabScope(
        scan_id=scan_id,
        target=LabTarget(
            target_id=MOCK_TARGET_ID,
            name="Mock Library API (simulated lab)",
            hosts=("mock-library.lab",),
        ),
        authorization=TargetAuthorization(
            authorization_id=f"auth-{scan_id}"[:64],
            target_id=MOCK_TARGET_ID,
            status="approved",
            valid_from=now - timedelta(minutes=5),
            valid_until=now + timedelta(hours=hours),
            allowed_categories=tuple(OwaspApiCategory),
            approved_by="lab-authorization-demo",
        ),
        auth_profiles=("anonymous", "user_a", "user_b"),
    )
